"""
Authentication and session management for Investigation System
Supports both in-memory (development) and database-backed (production) sessions.

All timestamp arithmetic uses timezone-aware UTC to avoid DST/local-time bugs.
DB columns are still TIMESTAMP (without TZ); we treat stored values as UTC by
attaching tzinfo=UTC after fetch and stripping it before write.
"""
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any
import secrets
import bcrypt
import os
import logging
import hashlib
from pydantic import BaseModel

logger = logging.getLogger(__name__)


def _utcnow() -> datetime:
    """Current time as a tz-aware UTC datetime."""
    return datetime.now(timezone.utc)


def _as_utc(dt: Optional[datetime]) -> Optional[datetime]:
    """Ensure a datetime is tz-aware UTC. Naive values from the DB are assumed UTC."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)

# Session storage backend: 'memory' or 'database'
SESSION_BACKEND = os.getenv('SESSION_BACKEND', 'database')
ALLOW_MEMORY_SESSION_FALLBACK = os.getenv('ALLOW_MEMORY_SESSION_FALLBACK', 'false').strip().lower() in {'1', 'true', 'yes', 'on'}

# Session max lifetime in hours (cookie max_age should match)
SESSION_MAX_HOURS = int(os.getenv('SESSION_MAX_HOURS', '24'))

# In-memory session store (fallback for development)
_memory_sessions: Dict[str, Any] = {}

# Database connection (lazy loaded)
_db_handler = None

def _get_db():
    """Get database handler for session storage"""
    global _db_handler
    if _db_handler is None:
        from database import DatabaseHandler
        _db_handler = DatabaseHandler()
    return _db_handler


class SessionData(BaseModel):
    analyst_id: int
    analyst_name: str
    email: str
    is_admin: bool
    must_change_password: bool
    created_at: datetime
    last_activity: datetime
    
class Session:
    """Manage user sessions with database or memory backend"""
    
    @staticmethod
    def create_session(analyst_id: int, analyst_name: str, email: str, is_admin: bool = False,
                       must_change_password: bool = False, ip_address: Optional[str] = None,
                       user_agent: Optional[str] = None) -> str:
        """Create a new session and return session token"""
        session_token = secrets.token_urlsafe(32)
        now = _utcnow()
        ua_hash = hashlib.sha256(user_agent.encode('utf-8')).hexdigest()[:32] if user_agent else None

        session_data = SessionData(
            analyst_id=analyst_id,
            analyst_name=analyst_name,
            email=email,
            is_admin=is_admin,
            must_change_password=must_change_password,
            created_at=now,
            last_activity=now
        )

        payload = session_data.model_dump()
        payload['ip_address'] = ip_address
        payload['user_agent_hash'] = ua_hash

        if SESSION_BACKEND == 'database':
            try:
                db = _get_db()
                db.create_session(session_token, payload)
                logger.debug(f"Created database session for {email}")
            except Exception as e:
                if ALLOW_MEMORY_SESSION_FALLBACK:
                    logger.warning(f"Failed to create database session, falling back to memory: {e}")
                    _memory_sessions[session_token] = session_data
                else:
                    logger.error("Database session creation failed and memory fallback is disabled; refusing to create session.", exc_info=True)
                    raise RuntimeError("Database session backend unavailable; session creation rejected") from e
        else:
            _memory_sessions[session_token] = session_data

        return session_token
    
    @staticmethod
    def create_session_with_token(session_token: str, analyst_id: int, analyst_name: str, email: str, is_admin: bool = False, must_change_password: bool = False):
        """Re-create a session using an existing token (e.g. after database clear)"""
        now = _utcnow()
        session_data = SessionData(
            analyst_id=analyst_id,
            analyst_name=analyst_name,
            email=email,
            is_admin=is_admin,
            must_change_password=must_change_password,
            created_at=now,
            last_activity=now
        )
        if SESSION_BACKEND == 'database':
            try:
                db = _get_db()
                db.create_session(session_token, session_data.model_dump())
                logger.debug(f"Re-created database session for {email}")
            except Exception as e:
                if ALLOW_MEMORY_SESSION_FALLBACK:
                    logger.warning(f"Failed to re-create database session, falling back to memory: {e}")
                    _memory_sessions[session_token] = session_data
                else:
                    logger.error("Database session recreation failed and memory fallback is disabled; refusing to restore session.", exc_info=True)
                    raise RuntimeError("Database session backend unavailable; session recreation rejected") from e
        else:
            _memory_sessions[session_token] = session_data
    
    @staticmethod
    def get_session(session_token: str) -> Optional[SessionData]:
        """Get session data if valid"""
        if not session_token:
            return None
            
        if SESSION_BACKEND == 'database':
            try:
                db = _get_db()
                session_dict = db.get_session(session_token)
                if not session_dict:
                    return None
                
                # Check expiration
                last_activity = session_dict.get('last_activity')
                if isinstance(last_activity, str):
                    last_activity = datetime.fromisoformat(last_activity)
                last_activity = _as_utc(last_activity)
                now = _utcnow()

                # Hard cap: SESSION_MAX_HOURS (absolute session lifetime)
                if now - last_activity > timedelta(hours=SESSION_MAX_HOURS):
                    db.delete_session(session_token)
                    try:
                        db.add_audit_log(action='session_expired', category='auth',
                                         actor_id=session_dict.get('analyst_id'),
                                         actor_name=session_dict.get('analyst_name'),
                                         actor_email=session_dict.get('email'),
                                         details={'reason': 'max_lifetime'})
                    except Exception:
                        pass
                    return None

                # Per-user inactivity timeout enforcement (server-side)
                try:
                    analyst = db.get_analyst_profile(session_dict.get('analyst_id'))
                    if analyst:
                        current_must_change = bool(analyst.get('must_change_password', False))
                        if session_dict.get('must_change_password', False) and not current_must_change:
                            db.clear_session_password_change(session_token)
                            session_dict['must_change_password'] = False
                        inactivity_ms = analyst.get('inactivity_timeout', 1800000) or 1800000
                        inactivity_delta = timedelta(milliseconds=inactivity_ms)
                        if now - last_activity > inactivity_delta:
                            db.delete_session(session_token)
                            logger.info(f"Session expired for {session_dict.get('email')} due to inactivity ({inactivity_ms}ms)")
                            try:
                                db.add_audit_log(action='session_expired', category='auth',
                                                 actor_id=session_dict.get('analyst_id'),
                                                 actor_name=session_dict.get('analyst_name'),
                                                 actor_email=session_dict.get('email'),
                                                 details={'reason': 'inactivity', 'timeout_ms': inactivity_ms})
                            except Exception:
                                pass
                            return None
                except Exception as e:
                    logger.warning(f"Could not check per-user timeout: {e}")

                # Heartbeat: only update last_activity if >30s since last update
                # (must be less than the minimum allowed timeout of 60s)
                if now - last_activity > timedelta(seconds=30):
                    db.update_session_activity(session_token)

                # Strip extra keys not part of SessionData before instantiation
                clean = {k: session_dict[k] for k in ('analyst_id', 'analyst_name', 'email',
                                                      'is_admin', 'must_change_password',
                                                      'created_at', 'last_activity')
                         if k in session_dict}
                return SessionData(**clean)
            except Exception as e:
                logger.error("Database session lookup failed; auth is failing closed because session fallback is disabled.", exc_info=True)
                return None
        
        # Memory fallback
        if session_token not in _memory_sessions:
            return None
        
        session = _memory_sessions[session_token]
        now = _utcnow()
        last_activity = _as_utc(session.last_activity)

        # Check if session expired
        if now - last_activity > timedelta(hours=SESSION_MAX_HOURS):
            del _memory_sessions[session_token]
            return None

        # Update last activity
        session.last_activity = now
        return session
    
    @staticmethod
    def delete_session(session_token: str) -> bool:
        """Delete a session"""
        deleted = False
        
        if SESSION_BACKEND == 'database':
            try:
                db = _get_db()
                deleted = db.delete_session(session_token)
            except Exception as e:
                logger.warning(f"Failed to delete database session: {e}")
        
        # Also remove from memory if present
        if session_token in _memory_sessions:
            del _memory_sessions[session_token]
            deleted = True
        
        return deleted

    @staticmethod
    def delete_user_sessions(analyst_id: int, except_token: Optional[str] = None) -> int:
        """Delete all sessions belonging to an analyst, optionally preserving one token.
        Returns the number of sessions removed."""
        removed = 0
        if SESSION_BACKEND == 'database':
            try:
                db = _get_db()
                removed = db.delete_user_sessions(analyst_id, except_token=except_token)
            except Exception as e:
                logger.warning(f"Failed to delete user sessions for analyst #{analyst_id}: {e}")

        # Memory store
        for tok, sess in list(_memory_sessions.items()):
            if sess.analyst_id == analyst_id and tok != except_token:
                del _memory_sessions[tok]
                removed += 1
        return removed
    
    @staticmethod
    def cleanup_expired_sessions() -> int:
        """Remove expired sessions (both hard 24h cap and per-user inactivity timeout)"""
        removed = 0
        
        if SESSION_BACKEND == 'database':
            try:
                db = _get_db()
                # Hard cap: remove sessions older than SESSION_MAX_HOURS
                removed = db.cleanup_expired_sessions(hours=SESSION_MAX_HOURS)
                # Per-user inactivity cleanup
                try:
                    per_user_removed = db.cleanup_inactive_sessions()
                    removed += per_user_removed
                    if per_user_removed > 0:
                        logger.info(f"Cleaned up {per_user_removed} sessions exceeding per-user inactivity timeout")
                except Exception as e:
                    logger.warning(f"Per-user inactivity cleanup failed: {e}")
                if removed > 0:
                    logger.info(f"Total cleaned up: {removed} expired database sessions")
            except Exception as e:
                logger.warning(f"Failed to cleanup database sessions: {e}")
        
        # Also cleanup memory sessions
        expired = []
        now = _utcnow()
        for token, session in _memory_sessions.items():
            if now - _as_utc(session.last_activity) > timedelta(hours=24):
                expired.append(token)
        
        for token in expired:
            del _memory_sessions[token]
        
        if expired:
            logger.info(f"Cleaned up {len(expired)} expired memory sessions")
        
        return removed + len(expired)
    
    @staticmethod
    def get_active_session_count() -> int:
        """Get count of active sessions"""
        if SESSION_BACKEND == 'database':
            return _get_db().get_active_session_count(SESSION_MAX_HOURS)

        now = _utcnow()
        return sum(
            now - _as_utc(session.last_activity) <= timedelta(hours=SESSION_MAX_HOURS)
            for session in _memory_sessions.values()
        )


class PasswordManager:
    """Password hashing and verification"""
    
    @staticmethod
    def hash_password(password: str) -> str:
        """Hash a password using bcrypt"""
        salt = bcrypt.gensalt(rounds=12)
        hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
        return hashed.decode('utf-8')
    
    @staticmethod
    def verify_password(password: str, hashed: str) -> bool:
        """Verify a password against its hash"""
        try:
            return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))
        except Exception:
            return False
    
    @staticmethod
    def validate_password_strength(password: str) -> tuple[bool, str]:
        """Validate password meets security requirements"""
        if len(password) < 8:
            return False, "Password must be at least 8 characters long"
        
        if not any(c.isupper() for c in password):
            return False, "Password must contain at least one uppercase letter"
        
        if not any(c.islower() for c in password):
            return False, "Password must contain at least one lowercase letter"
        
        if not any(c.isdigit() for c in password):
            return False, "Password must contain at least one number"
        
        if not any(c in '!@#$%^&*()_+-=[]{}|;:\'",./<>?' for c in password):
            return False, "Password must contain at least one special character"
        
        return True, "Password meets requirements"

