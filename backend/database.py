import psycopg2
from psycopg2 import sql, extras, pool
import json
import os
import logging
import re

# Configure logging early so we can log during module import
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

try:
    # Prefer using python-dotenv to load a project-root .env
    from dotenv import load_dotenv, find_dotenv

    dotenv_path = find_dotenv()
    if dotenv_path:
        load_dotenv(dotenv_path)
        logger.info(f"Loaded environment variables from {dotenv_path}")
    else:
        logger.info("No .env file found by find_dotenv(); using process environment")
except Exception:
    logger.info("python-dotenv not installed; using process environment")
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple, Any

class DatabaseHandler:
    """
    Handles all database operations for the investigation system.
    Uses connection pooling for better performance and resource management.
    Implements best practices for PostgreSQL connections.
    """
    
    def __init__(self, host: str = None, port: int = None, 
                 database: str = None, user: str = None, 
                 password: str = None, min_connections: int = 2, max_connections: int = 20):
        """
        Initialize database connection parameters.
        Reads from environment variables if not provided.
        
        Args:
            host: Database host address
            port: Database port number
            database: Database name
            user: Database user
            password: Database password
            min_connections: Minimum connections in pool
            max_connections: Maximum connections in pool
        """
        # Read from environment variables with fallback to defaults.
        # Accept multiple common names (DATABASE_* or POSTGRES_*) so .env.example works.
        self.host = host or os.getenv('DATABASE_HOST') or os.getenv('POSTGRES_HOST') or 'localhost'
        port_env = os.getenv('DATABASE_PORT') or os.getenv('POSTGRES_PORT') or '5432'
        try:
            self.port = port or int(port_env)
        except Exception:
            self.port = 5432
        self.database = database or os.getenv('DATABASE_NAME') or os.getenv('POSTGRES_DB') or 'investigations'
        self.user = user or os.getenv('DATABASE_USER') or os.getenv('POSTGRES_USER') or 'postgres'
        # Prefer explicit DATABASE_PASSWORD, fall back to POSTGRES_PASSWORD
        self.password = password or os.getenv('DATABASE_PASSWORD') or os.getenv('POSTGRES_PASSWORD') or ''
        self.connection = None
        self.connection_pool = None
        self._connection_established = False
        
        # Try to create connection pool
        try:
            self.connection_pool = pool.SimpleConnectionPool(
                min_connections,
                max_connections,
                host=self.host,
                port=self.port,
                database=self.database,
                user=self.user,
                password=self.password
            )
            logger.info("Connection pool created successfully")
        except Exception as e:
            logger.warning(f"Failed to create connection pool: {e}. Will use direct connections.")
    
    @property
    def pool(self):
        """Get the connection pool for monitoring"""
        return self.connection_pool
    
    def get_connection(self):
        """
        Get database connection from pool or create new connection.
        
        Returns:
            Database connection object
            
        Raises:
            Exception: If connection cannot be established
        """
        try:
            # Try to use connection pool first
            if self.connection_pool:
                return self.connection_pool.getconn()
            
            # Fallback to direct connection
            if self.connection is None or self.connection.closed:
                self.connection = psycopg2.connect(
                    host=self.host,
                    port=self.port,
                    database=self.database,
                    user=self.user,
                    password=self.password
                )
            return self.connection
        except psycopg2.Error as e:
            logger.error(f"Failed to connect to database: {e}")
            raise Exception(f"Failed to connect to database: {e}")
    
    def return_connection(self, conn):
        """
        Return connection to pool or close it.
        
        Args:
            conn: Connection to return
        """
        try:
            if self.connection_pool and conn:
                self.connection_pool.putconn(conn)
            elif conn and not conn.closed:
                conn.close()
        except Exception as e:
            logger.warning(f"Error returning connection: {e}")
    
    def test_connection(self) -> Tuple[bool, str]:
        """
        Test database connection.
        
        Returns:
            Tuple of (success, message)
        """
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            cursor.execute('SELECT 1')
            cursor.close()
            self._connection_established = True
            return True, "Connection successful"
        except Exception as e:
            self._connection_established = False
            logger.error(f"Connection test failed: {e}")
            return False, str(e)
        finally:
            if conn:
                self.return_connection(conn)
    
    def close_connection(self):
        """Close all database connections and connection pool."""
        try:
            if self.connection_pool:
                self.connection_pool.closeall()
                logger.info("Connection pool closed")
            if self.connection and not self.connection.closed:
                self.connection.close()
                logger.info("Direct connection closed")
        except Exception as e:
            logger.error(f"Error closing connections: {e}")
    
    def close(self):
        """Alias for close_connection() - called by FastAPI shutdown event."""
        self.close_connection()
    
    def init_database(self) -> Tuple[bool, str]:
        """
        Create database tables and indexes if they don't exist.
        
        Returns:
            Tuple of (success, message)
        """
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            # Analyst profiles table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS analyst_profiles (
                    id SERIAL PRIMARY KEY,
                    first_name TEXT NOT NULL,
                    last_name TEXT NOT NULL,
                    team_name TEXT NOT NULL,
                    location TEXT NOT NULL,
                    email TEXT,
                    is_active BOOLEAN DEFAULT TRUE,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Main investigations table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS investigations (
                    id SERIAL PRIMARY KEY,
                    title TEXT NOT NULL,
                    incident_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    analyst TEXT NOT NULL,
                    analyst_id INTEGER,
                    affected_systems TEXT,
                    incident_datetime TEXT,
                    description TEXT NOT NULL,
                    initial_findings TEXT,
                    actions_taken TEXT,
                    iocs JSONB,
                    recommendations TEXT,
                    evidence_notes TEXT,
                    tags JSONB,
                    investigation_datetime TIMESTAMP,
                    detection_datetime TIMESTAMP,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (analyst_id) REFERENCES analyst_profiles(id) ON DELETE SET NULL
                )
            ''')
            
            # Add investigation_datetime column if it doesn't exist (for migration)
            cursor.execute('''
                DO $$ 
                BEGIN 
                    IF NOT EXISTS (
                        SELECT 1 FROM information_schema.columns 
                        WHERE table_name='investigations' AND column_name='investigation_datetime'
                    ) THEN
                        ALTER TABLE investigations ADD COLUMN investigation_datetime TIMESTAMP;
                    END IF;
                END $$;
            ''')
            
            # Add detection_datetime column if it doesn't exist (for migration)
            cursor.execute('''
                DO $$ 
                BEGIN 
                    IF NOT EXISTS (
                        SELECT 1 FROM information_schema.columns 
                        WHERE table_name='investigations' AND column_name='detection_datetime'
                    ) THEN
                        ALTER TABLE investigations ADD COLUMN detection_datetime TIMESTAMP;
                    END IF;
                END $$;
            ''')
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS investigation_comments (
                    id SERIAL PRIMARY KEY,
                    investigation_id INTEGER NOT NULL,
                    analyst TEXT NOT NULL,
                    analyst_id INTEGER,
                    comment TEXT NOT NULL,
                    comment_type TEXT DEFAULT 'update',
                    timeline_order INTEGER DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
                    FOREIGN KEY (analyst_id) REFERENCES analyst_profiles(id) ON DELETE SET NULL
                )
            ''')
            
            # Attachments table for screenshots and files
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS investigation_attachments (
                    id SERIAL PRIMARY KEY,
                    investigation_id INTEGER NOT NULL,
                    filename TEXT NOT NULL,
                    file_type TEXT NOT NULL,
                    file_data BYTEA NOT NULL,
                    file_size INTEGER,
                    uploaded_by TEXT NOT NULL,
                    uploaded_by_id INTEGER,
                    description TEXT,
                    timeline_order INTEGER DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
                    FOREIGN KEY (uploaded_by_id) REFERENCES analyst_profiles(id) ON DELETE SET NULL
                )
            ''')
            
            # Attachment comments table for file annotations
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS attachment_comments (
                    id SERIAL PRIMARY KEY,
                    attachment_id INTEGER NOT NULL,
                    analyst TEXT NOT NULL,
                    analyst_id INTEGER,
                    comment TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (attachment_id) REFERENCES investigation_attachments(id) ON DELETE CASCADE,
                    FOREIGN KEY (analyst_id) REFERENCES analyst_profiles(id) ON DELETE SET NULL
                )
            ''')
            
            # IPAM (IP Address Management) table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS ipam_entries (
                    id SERIAL PRIMARY KEY,
                    network TEXT NOT NULL UNIQUE,
                    system_name TEXT,
                    vlan INTEGER,
                    device_type TEXT,
                    os TEXT,
                    description TEXT,
                    comments JSONB DEFAULT '[]'::jsonb,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Add device_type column if it doesn't exist (for migration)
            cursor.execute('''
                DO $$ 
                BEGIN 
                    IF NOT EXISTS (
                        SELECT 1 FROM information_schema.columns 
                        WHERE table_name='ipam_entries' AND column_name='device_type'
                    ) THEN
                        ALTER TABLE ipam_entries ADD COLUMN device_type TEXT;
                    END IF;
                END $$;
            ''')
            
            # Migrate vlan to integer if it's text (for migration)
            cursor.execute('''
                DO $$ 
                BEGIN 
                    IF EXISTS (
                        SELECT 1 FROM information_schema.columns 
                        WHERE table_name='ipam_entries' AND column_name='vlan' AND data_type='text'
                    ) THEN
                        ALTER TABLE ipam_entries ALTER COLUMN vlan TYPE INTEGER USING vlan::integer;
                    END IF;
                END $$;
            ''')
            
            # Migrate comments to JSONB if it's text (for migration)
            cursor.execute('''
                DO $$ 
                BEGIN 
                    IF EXISTS (
                        SELECT 1 FROM information_schema.columns 
                        WHERE table_name='ipam_entries' AND column_name='comments' AND data_type='text'
                    ) THEN
                        ALTER TABLE ipam_entries ALTER COLUMN comments TYPE JSONB USING 
                            CASE 
                                WHEN comments IS NULL OR comments = '' THEN '[]'::jsonb
                                ELSE jsonb_build_array(jsonb_build_object('text', comments, 'timestamp', CURRENT_TIMESTAMP, 'analyst', 'System'))
                            END;
                        ALTER TABLE ipam_entries ALTER COLUMN comments SET DEFAULT '[]'::jsonb;
                    END IF;
                END $$;
            ''')
            
            # Add unique constraint on network field if it doesn't exist
            cursor.execute('''
                DO $$ 
                BEGIN 
                    IF NOT EXISTS (
                        SELECT 1 FROM pg_constraint 
                        WHERE conname = 'ipam_entries_network_key'
                    ) THEN
                        -- First, remove any duplicate networks (keep the oldest)
                        DELETE FROM ipam_entries a USING ipam_entries b 
                        WHERE a.id > b.id AND LOWER(a.network) = LOWER(b.network);
                        
                        -- Then add the unique constraint
                        ALTER TABLE ipam_entries ADD CONSTRAINT ipam_entries_network_key UNIQUE (network);
                    END IF;
                END $$;
            ''')
            
            # Create indexes for better query performance (excluding timeline_order indexes initially)
            indexes = [
                'CREATE INDEX IF NOT EXISTS idx_severity ON investigations(severity)',
                'CREATE INDEX IF NOT EXISTS idx_status ON investigations(status)',
                'CREATE INDEX IF NOT EXISTS idx_incident_type ON investigations(incident_type)',
                'CREATE INDEX IF NOT EXISTS idx_created_at ON investigations(created_at)',
                'CREATE INDEX IF NOT EXISTS idx_updated_at ON investigations(updated_at)',
                'CREATE INDEX IF NOT EXISTS idx_analyst ON investigations(analyst)',
                'CREATE INDEX IF NOT EXISTS idx_analyst_id ON investigations(analyst_id)',
                'CREATE INDEX IF NOT EXISTS idx_tags ON investigations USING GIN (tags)',
                'CREATE INDEX IF NOT EXISTS idx_iocs ON investigations USING GIN (iocs)',
                'CREATE INDEX IF NOT EXISTS idx_comments_investigation ON investigation_comments(investigation_id)',
                'CREATE INDEX IF NOT EXISTS idx_comments_created_at ON investigation_comments(created_at)',
                'CREATE INDEX IF NOT EXISTS idx_comments_analyst_id ON investigation_comments(analyst_id)',
                'CREATE INDEX IF NOT EXISTS idx_attachments_investigation ON investigation_attachments(investigation_id)',
                'CREATE INDEX IF NOT EXISTS idx_attachments_created_at ON investigation_attachments(created_at)',
                'CREATE INDEX IF NOT EXISTS idx_attachments_analyst_id ON investigation_attachments(uploaded_by_id)',
                'CREATE INDEX IF NOT EXISTS idx_attachment_comments ON attachment_comments(attachment_id)',
                'CREATE INDEX IF NOT EXISTS idx_ipam_network ON ipam_entries(network)',
                'CREATE INDEX IF NOT EXISTS idx_ipam_vlan ON ipam_entries(vlan)',
                'CREATE INDEX IF NOT EXISTS idx_ipam_device_type ON ipam_entries(device_type)',
                'CREATE INDEX IF NOT EXISTS idx_analyst_active ON analyst_profiles(is_active)',
                'CREATE INDEX IF NOT EXISTS idx_analyst_email ON analyst_profiles(email)'
            ]
            
            for index_query in indexes:
                cursor.execute(index_query)
            
            # Add migration logic for existing tables
            # Check if timeline_order column exists in investigation_comments
            cursor.execute("""
                SELECT column_name 
                FROM information_schema.columns 
                WHERE table_name='investigation_comments' 
                AND column_name='timeline_order'
            """)
            if not cursor.fetchone():
                logger.info("Adding timeline_order column to investigation_comments")
                cursor.execute("""
                    ALTER TABLE investigation_comments 
                    ADD COLUMN timeline_order INTEGER DEFAULT 0
                """)
                cursor.execute("""
                    CREATE INDEX IF NOT EXISTS idx_comments_timeline_order 
                    ON investigation_comments(timeline_order)
                """)
            
            # Check if timeline_order column exists in investigation_attachments
            cursor.execute("""
                SELECT column_name 
                FROM information_schema.columns 
                WHERE table_name='investigation_attachments' 
                AND column_name='timeline_order'
            """)
            if not cursor.fetchone():
                logger.info("Adding timeline_order column to investigation_attachments")
                cursor.execute("""
                    ALTER TABLE investigation_attachments 
                    ADD COLUMN timeline_order INTEGER DEFAULT 0
                """)
                cursor.execute("""
                    CREATE INDEX IF NOT EXISTS idx_attachments_timeline_order 
                    ON investigation_attachments(timeline_order)
                """)
            
            conn.commit()
            cursor.close()
            self._connection_established = True
            logger.info("Database initialized successfully")
            return True, "Database initialized successfully"
            
        except Exception as e:
            logger.error(f"Failed to initialize database: {e}")
            if conn:
                conn.rollback()
            return False, f"Failed to initialize database: {e}"
        finally:
            if conn:
                self.return_connection(conn)
    
    def add_investigation(self, title: str, description: str, incident_type: str, 
                         severity: str, status: str, analyst: str,
                         affected_systems: str = '', initial_findings: str = '',
                         actions_taken: str = '', recommendations: str = '',
                         iocs: str = '{}') -> Optional[int]:
        """
        Add a new investigation (wrapper for create_investigation).
        
        Returns:
            Investigation ID if successful, None otherwise
        """
        data = {
            'title': title,
            'description': description,
            'incident_type': incident_type,
            'severity': severity,
            'status': status,
            'analyst': analyst,
            'affected_systems': affected_systems,
            'initial_findings': initial_findings,
            'actions_taken': actions_taken,
            'recommendations': recommendations,
            'iocs': json.loads(iocs) if isinstance(iocs, str) else iocs
        }
        return self.create_investigation(data)
    
    def create_investigation(self, data: Dict[str, Any]) -> Optional[int]:
        """
        Create a new investigation record.
        
        Args:
            data: Dictionary containing investigation data
            
        Returns:
            Investigation ID if successful, None otherwise
        """
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            # Convert complex data to JSON
            iocs_json = json.dumps(data.get('iocs', {}))
            tags_json = json.dumps(data.get('tags', []))
            
            cursor.execute('''
                INSERT INTO investigations (
                    title, incident_type, severity, status, analyst, analyst_id,
                    affected_systems, incident_datetime, description,
                    initial_findings, actions_taken, iocs, recommendations,
                    evidence_notes, tags, investigation_datetime, detection_datetime
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
            ''', (
                data['title'],
                data['incident_type'],
                data['severity'],
                data['status'],
                data['analyst'],
                data.get('analyst_id'),
                data.get('affected_systems', ''),
                data.get('incident_datetime', ''),
                data['description'],
                data.get('initial_findings', ''),
                data.get('actions_taken', ''),
                iocs_json,
                data.get('recommendations', ''),
                data.get('evidence_notes', ''),
                tags_json,
                data.get('investigation_datetime'),
                data.get('detection_datetime')
            ))
            
            investigation_id = cursor.fetchone()[0]
            conn.commit()
            cursor.close()
            logger.info(f"Created investigation #{investigation_id}")
            return investigation_id
        
        except Exception as e:
            logger.error(f"Error creating investigation: {e}")
            if conn:
                conn.rollback()
            return None
        finally:
            if conn:
                self.return_connection(conn)
    
    def get_investigation(self, investigation_id: int) -> Optional[Dict[str, Any]]:
        """
        Get a single investigation by ID.
        
        Args:
            investigation_id: Investigation ID
            
        Returns:
            Investigation dictionary or None if not found
        """
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor(cursor_factory=extras.RealDictCursor)
            
            cursor.execute('SELECT * FROM investigations WHERE id = %s', (investigation_id,))
            row = cursor.fetchone()
            cursor.close()
            
            if row:
                result = dict(row)
                # Parse JSON strings back to objects
                if 'iocs' in result and isinstance(result['iocs'], str):
                    try:
                        result['iocs'] = json.loads(result['iocs'])
                    except:
                        result['iocs'] = {}
                if 'tags' in result and isinstance(result['tags'], str):
                    try:
                        result['tags'] = json.loads(result['tags'])
                    except:
                        result['tags'] = []
                return result
            return None
            
        except Exception as e:
            logger.error(f"Error getting investigation: {e}")
            return None
        finally:
            if conn:
                self.return_connection(conn)
    
    def get_all_investigations(self, severity=None, status=None, incident_type=None, search=None):
        """Get all investigations with optional filters"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor(cursor_factory=extras.RealDictCursor)
            
            query = 'SELECT * FROM investigations WHERE 1=1'
            params = []
            
            if severity:
                query += ' AND severity = ANY(%s)'
                params.append(severity)
            
            if status:
                query += ' AND status = ANY(%s)'
                params.append(status)
            
            if incident_type:
                query += ' AND incident_type = ANY(%s)'
                params.append(incident_type)
            
            if search:
                query += ' AND (title ILIKE %s OR description ILIKE %s OR analyst ILIKE %s)'
                search_term = f'%{search}%'
                params.extend([search_term, search_term, search_term])
            
            query += ' ORDER BY created_at DESC'
            
            cursor.execute(query, params)
            rows = cursor.fetchall()
            cursor.close()
            
            # Parse JSON strings back to objects
            results = []
            for row in rows:
                result = dict(row)
                if 'iocs' in result and isinstance(result['iocs'], str):
                    try:
                        result['iocs'] = json.loads(result['iocs'])
                    except:
                        result['iocs'] = {}
                if 'tags' in result and isinstance(result['tags'], str):
                    try:
                        result['tags'] = json.loads(result['tags'])
                    except:
                        result['tags'] = []
                results.append(result)
            
            return results
        except Exception as e:
            logger.error(f"Error getting investigations: {e}")
            return []
        finally:
            if conn:
                self.return_connection(conn)
    
    def get_recent_investigations(self, limit=10):
        """Get most recent investigations"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor(cursor_factory=extras.RealDictCursor)
            
            cursor.execute('SELECT * FROM investigations ORDER BY created_at DESC LIMIT %s', (limit,))
            rows = cursor.fetchall()
            cursor.close()
            
            # Parse JSON strings back to objects
            results = []
            for row in rows:
                result = dict(row)
                if 'iocs' in result and isinstance(result['iocs'], str):
                    try:
                        result['iocs'] = json.loads(result['iocs'])
                    except:
                        result['iocs'] = {}
                if 'tags' in result and isinstance(result['tags'], str):
                    try:
                        result['tags'] = json.loads(result['tags'])
                    except:
                        result['tags'] = []
                results.append(result)
            
            return results
        except Exception as e:
            logger.error(f"Error getting recent investigations: {e}")
            return []
        finally:
            if conn:
                self.return_connection(conn)
    
    def update_investigation(self, investigation_id, **kwargs):
        """Update an existing investigation with keyword arguments"""
        conn = None
        try:
            # Get existing investigation
            existing = self.get_investigation(investigation_id)
            if not existing:
                return False
            
            # Merge existing data with updates
            data = dict(existing)
            data.update(kwargs)
            
            conn = self.get_connection()
            cursor = conn.cursor()
            
            # Convert complex data to JSON if needed
            iocs_data = data.get('iocs', {})
            if isinstance(iocs_data, str):
                iocs_json = iocs_data
            else:
                iocs_json = json.dumps(iocs_data)
            
            tags_data = data.get('tags', [])
            if isinstance(tags_data, str):
                tags_json = tags_data
            else:
                tags_json = json.dumps(tags_data)
            
            cursor.execute('''
                UPDATE investigations SET
                    title = %s, incident_type = %s, severity = %s, status = %s,
                    analyst = %s, analyst_id = %s, affected_systems = %s, incident_datetime = %s,
                    description = %s, initial_findings = %s, actions_taken = %s,
                    iocs = %s, recommendations = %s, evidence_notes = %s, tags = %s,
                    investigation_datetime = %s, detection_datetime = %s,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = %s
            ''', (
                data['title'],
                data['incident_type'],
                data['severity'],
                data['status'],
                data['analyst'],
                data.get('analyst_id'),
                data.get('affected_systems', ''),
                data.get('incident_datetime', ''),
                data['description'],
                data.get('initial_findings', ''),
                data.get('actions_taken', ''),
                iocs_json,
                data.get('recommendations', ''),
                data.get('evidence_notes', ''),
                tags_json,
                data.get('investigation_datetime'),
                data.get('detection_datetime'),
                investigation_id
            ))
            
            conn.commit()
            cursor.close()
            logger.info(f"Updated investigation {investigation_id} successfully")
            return True
        
        except Exception as e:
            logger.error(f"Error updating investigation {investigation_id}: {e}")
            if conn:
                conn.rollback()
            import traceback
            traceback.print_exc()
            return False
        finally:
            if conn:
                self.return_connection(conn)
    
    def delete_investigation(self, investigation_id):
        """Delete an investigation"""
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('DELETE FROM investigations WHERE id = %s', (investigation_id,))
            conn.commit()
            cursor.close()
            logger.info(f"Deleted investigation #{investigation_id}")
            return True
        
        except Exception as e:
            logger.error(f"Error deleting investigation: {e}")
            if conn:
                conn.rollback()
            return False
        finally:
            if conn:
                self.return_connection(conn)
    
    def get_statistics(self):
        """Get dashboard statistics"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            # Total investigations
            cursor.execute('SELECT COUNT(*) FROM investigations')
            total = cursor.fetchone()[0]
            
            # Open investigations
            cursor.execute('SELECT COUNT(*) FROM investigations WHERE status = %s', ('Open',))
            open_count = cursor.fetchone()[0]
            
            # Critical investigations
            cursor.execute('SELECT COUNT(*) FROM investigations WHERE severity = %s', ('Critical',))
            critical = cursor.fetchone()[0]
            
            # Closed this month
            month_ago = (datetime.now() - timedelta(days=30)).strftime('%Y-%m-%d')
            cursor.execute('''
                SELECT COUNT(*) FROM investigations 
                WHERE status = %s AND created_at >= %s
            ''', ('Closed', month_ago))
            closed_this_month = cursor.fetchone()[0]
            
            cursor.close()
            
            return {
                'total': total,
                'open': open_count,
                'critical': critical,
                'closed_this_month': closed_this_month
            }
        except Exception as e:
            logger.error(f"Error getting statistics: {e}")
            return {
                'total': 0,
                'open': 0,
                'critical': 0,
                'closed_this_month': 0
            }
        finally:
            if conn:
                self.return_connection(conn)
    
    def search_by_ioc(self, ioc_type, ioc_value):
        """Search investigations by specific IOC"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor(cursor_factory=extras.RealDictCursor)
            
            cursor.execute('SELECT * FROM investigations')
            rows = cursor.fetchall()
            cursor.close()
            
            results = []
            for row in rows:
                inv = dict(row)
                iocs = inv.get('iocs', {})
                if isinstance(iocs, str):
                    iocs = json.loads(iocs)
                
                if ioc_type in iocs:
                    if ioc_value in iocs[ioc_type]:
                        results.append(inv)
            
            return results
        except Exception as e:
            logger.error(f"Error searching by IOC: {e}")
            return []
        finally:
            if conn:
                self.return_connection(conn)
    
    def get_investigations_by_date_range(self, start_date, end_date):
        """Get investigations within a date range"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor(cursor_factory=extras.RealDictCursor)
            
            cursor.execute('''
                SELECT * FROM investigations 
                WHERE created_at BETWEEN %s AND %s
                ORDER BY created_at DESC
            ''', (start_date, end_date))
            
            rows = cursor.fetchall()
            cursor.close()
            
            return [dict(row) for row in rows]
        except Exception as e:
            logger.error(f"Error getting investigations by date range: {e}")
            return []
        finally:
            if conn:
                self.return_connection(conn)
    
    def add_comment(self, investigation_id, analyst, comment, comment_type='update', analyst_id=None):
        """Add a comment/timeline entry to an investigation"""
        conn = None
        try:
            # Validate inputs
            if not investigation_id or not isinstance(investigation_id, int):
                logger.error(f"Invalid investigation_id: {investigation_id}")
                return None
            
            if not comment or not isinstance(comment, str) or not comment.strip():
                logger.error("Comment text is required and must be non-empty")
                return None
            
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO investigation_comments 
                (investigation_id, analyst, analyst_id, comment, comment_type)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id
            ''', (investigation_id, analyst, analyst_id, comment, comment_type))
            
            comment_id = cursor.fetchone()[0]
            conn.commit()
            cursor.close()
            logger.info(f"Added {comment_type} comment to investigation {investigation_id}")
            return comment_id
        
        except Exception as e:
            logger.error(f"Error adding comment to investigation {investigation_id}: {e}")
            if conn:
                conn.rollback()
            import traceback
            traceback.print_exc()
            return None
        finally:
            if conn:
                self.return_connection(conn)
    
    def get_comments(self, investigation_id):
        """Get all comments for an investigation, ordered by time"""
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor(cursor_factory=extras.RealDictCursor)
            
            cursor.execute('''
                SELECT id, investigation_id, analyst, comment, comment_type, created_at, timeline_order
                FROM investigation_comments
                WHERE investigation_id = %s
                ORDER BY created_at ASC
            ''', (investigation_id,))
            
            rows = cursor.fetchall()
            cursor.close()
            
            # Convert to list of dicts
            result = [dict(row) for row in rows]
            return result
        except Exception as e:
            logger.error(f"Error getting comments: {e}")
            import traceback
            traceback.print_exc()
            return []
        finally:
            if conn:
                self.return_connection(conn)
    
    def get_comment_count(self, investigation_id):
        """Get the number of comments for an investigation"""
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT COUNT(*) FROM investigation_comments
                WHERE investigation_id = %s
            ''', (investigation_id,))
            
            count = cursor.fetchone()[0]
            cursor.close()
            return count
        except Exception as e:
            logger.error(f"Error getting comment count: {e}")
            return 0
        finally:
            if conn:
                self.return_connection(conn)
    
    def delete_comment(self, comment_id):
        """Delete a specific comment"""
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('DELETE FROM investigation_comments WHERE id = %s', (comment_id,))
            conn.commit()
            cursor.close()
            return True
        
        except Exception as e:
            logger.error(f"Error deleting comment: {e}")
            if conn:
                conn.rollback()
            return False
        finally:
            if conn:
                self.return_connection(conn)
    
    def add_attachment(self, investigation_id, filename, file_data, file_type, 
                       uploaded_by, file_size=None, description=None, uploaded_by_id=None):
        """Add an attachment to an investigation"""
        conn = None
        try:
            # Validate inputs
            if not investigation_id or not isinstance(investigation_id, int):
                logger.error(f"Invalid investigation_id: {investigation_id}")
                return None
            
            if not filename or not isinstance(filename, str):
                logger.error("Filename is required")
                return None
            
            if not file_data or len(file_data) == 0:
                logger.error("File data is required and cannot be empty")
                return None
            
            conn = self.get_connection()
            cursor = conn.cursor()
            
            # Calculate file size if not provided
            if file_size is None:
                file_size = len(file_data)
            
            if file_size <= 0:
                logger.error(f"Invalid file size: {file_size}")
                return None
            
            cursor.execute('''
                INSERT INTO investigation_attachments (
                    investigation_id, filename, file_type, file_data, file_size, uploaded_by, uploaded_by_id, description
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
            ''', (investigation_id, filename, file_type, file_data, file_size, uploaded_by, uploaded_by_id, description))
            
            attachment_id = cursor.fetchone()[0]
            conn.commit()
            cursor.close()
            logger.info(f"Added attachment {filename} to investigation {investigation_id} ({file_size} bytes)")
            return attachment_id
        
        except Exception as e:
            logger.error(f"Error adding attachment to investigation {investigation_id}: {e}")
            if conn:
                conn.rollback()
            import traceback
            traceback.print_exc()
            return None
        finally:
            if conn:
                self.return_connection(conn)
    
    def get_attachments(self, investigation_id):
        """Get all attachments for an investigation (metadata only, no file data)"""
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor(cursor_factory=extras.RealDictCursor)
            
            cursor.execute('''
                SELECT id, investigation_id, filename, file_type, file_size, uploaded_by, description, created_at, timeline_order
                FROM investigation_attachments
                WHERE investigation_id = %s
                ORDER BY created_at DESC
            ''', (investigation_id,))
            
            rows = cursor.fetchall()
            cursor.close()
            
            return [dict(row) for row in rows]
        except Exception as e:
            logger.error(f"Error getting attachments: {e}")
            return []
        finally:
            if conn:
                self.return_connection(conn)
    
    def get_attachment_data(self, attachment_id):
        """Get full attachment data including file content"""
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor(cursor_factory=extras.RealDictCursor)
            
            cursor.execute('''
                SELECT id, investigation_id, filename, file_type, file_data, file_size, uploaded_by, description, created_at
                FROM investigation_attachments
                WHERE id = %s
            ''', (attachment_id,))
            
            row = cursor.fetchone()
            cursor.close()
            
            return dict(row) if row else None
        except Exception as e:
            logger.error(f"Error getting attachment data: {e}")
            return None
        finally:
            if conn:
                self.return_connection(conn)
    
    def get_attachment_count(self, investigation_id):
        """Get the number of attachments for an investigation"""
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT COUNT(*) FROM investigation_attachments
                WHERE investigation_id = %s
            ''', (investigation_id,))
            
            count = cursor.fetchone()[0]
            cursor.close()
            return count
        except Exception as e:
            logger.error(f"Error getting attachment count: {e}")
            return 0
        finally:
            if conn:
                self.return_connection(conn)
    
    def delete_attachment(self, attachment_id):
        """Delete a specific attachment"""
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('DELETE FROM investigation_attachments WHERE id = %s', (attachment_id,))
            conn.commit()
            cursor.close()
            return True
        
        except Exception as e:
            logger.error(f"Error deleting attachment: {e}")
            if conn:
                conn.rollback()
            return False
        finally:
            if conn:
                self.return_connection(conn)
    
    def update_timeline_order(self, item_type, item_id, new_order):
        """Update the timeline order for a comment or attachment"""
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            if item_type == 'comment':
                cursor.execute('''
                    UPDATE investigation_comments 
                    SET timeline_order = %s 
                    WHERE id = %s
                ''', (new_order, item_id))
            elif item_type == 'attachment':
                cursor.execute('''
                    UPDATE investigation_attachments 
                    SET timeline_order = %s 
                    WHERE id = %s
                ''', (new_order, item_id))
            
            conn.commit()
            cursor.close()
            logger.info(f"Updated timeline order for {item_type} {item_id} to {new_order}")
            return True
        
        except Exception as e:
            logger.error(f"Error updating timeline order: {e}")
            if conn:
                conn.rollback()
            return False
        finally:
            if conn:
                self.return_connection(conn)
    
    def add_attachment_comment(self, attachment_id, analyst, comment, analyst_id=None):
        """Add a comment to a specific attachment"""
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO attachment_comments (attachment_id, analyst, analyst_id, comment)
                VALUES (%s, %s, %s, %s)
                RETURNING id
            ''', (attachment_id, analyst, analyst_id, comment))
            
            comment_id = cursor.fetchone()[0]
            conn.commit()
            cursor.close()
            logger.info(f"Added comment to attachment {attachment_id}")
            return comment_id
        
        except Exception as e:
            logger.error(f"Error adding attachment comment: {e}")
            if conn:
                conn.rollback()
            return None
        finally:
            if conn:
                self.return_connection(conn)
    
    def get_attachment_comments(self, attachment_id):
        """Get all comments for a specific attachment"""
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor(cursor_factory=extras.RealDictCursor)
            
            cursor.execute('''
                SELECT * FROM attachment_comments
                WHERE attachment_id = %s
                ORDER BY created_at ASC
            ''', (attachment_id,))
            
            comments = cursor.fetchall()
            cursor.close()
            return [dict(comment) for comment in comments]
        
        except Exception as e:
            logger.error(f"Error getting attachment comments: {e}")
            return []
        finally:
            if conn:
                self.return_connection(conn)
    
    def delete_attachment_comment(self, comment_id):
        """Delete a comment from an attachment"""
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('DELETE FROM attachment_comments WHERE id = %s', (comment_id,))
            conn.commit()
            cursor.close()
            return True
        
        except Exception as e:
            logger.error(f"Error deleting attachment comment: {e}")
            if conn:
                conn.rollback()
            return False
        finally:
            if conn:
                self.return_connection(conn)
    
    # ============================================================================
    # ANALYST PROFILE METHODS
    # ============================================================================
    
    def create_analyst_profile(self, first_name: str, last_name: str, team_name: str, 
                               location: str, email: str = None) -> Optional[int]:
        """Create a new analyst profile"""
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO analyst_profiles (first_name, last_name, team_name, location, email)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id
            ''', (first_name, last_name, team_name, location, email))
            
            analyst_id = cursor.fetchone()[0]
            conn.commit()
            cursor.close()
            logger.info(f"Created analyst profile #{analyst_id} for {first_name} {last_name}")
            return analyst_id
        
        except Exception as e:
            logger.error(f"Error creating analyst profile: {e}")
            if conn:
                conn.rollback()
            return None
        finally:
            if conn:
                self.return_connection(conn)
    
    def get_analyst_profile(self, analyst_id: int) -> Optional[Dict[str, Any]]:
        """Get a single analyst profile by ID"""
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor(cursor_factory=extras.RealDictCursor)
            
            cursor.execute('SELECT * FROM analyst_profiles WHERE id = %s', (analyst_id,))
            row = cursor.fetchone()
            cursor.close()
            
            return dict(row) if row else None
        except Exception as e:
            logger.error(f"Error getting analyst profile: {e}")
            return None
        finally:
            if conn:
                self.return_connection(conn)
    
    def get_all_analyst_profiles(self, active_only: bool = True) -> List[Dict[str, Any]]:
        """Get all analyst profiles"""
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor(cursor_factory=extras.RealDictCursor)
            
            if active_only:
                cursor.execute('SELECT * FROM analyst_profiles WHERE is_active = TRUE ORDER BY last_name, first_name')
            else:
                cursor.execute('SELECT * FROM analyst_profiles ORDER BY last_name, first_name')
            
            rows = cursor.fetchall()
            cursor.close()
            
            return [dict(row) for row in rows]
        except Exception as e:
            logger.error(f"Error getting analyst profiles: {e}")
            return []
        finally:
            if conn:
                self.return_connection(conn)
    
    def update_analyst_profile(self, analyst_id: int, **kwargs) -> bool:
        """Update an analyst profile"""
        conn = None
        try:
            existing = self.get_analyst_profile(analyst_id)
            if not existing:
                return False
            
            data = dict(existing)
            data.update(kwargs)
            
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                UPDATE analyst_profiles SET
                    first_name = %s, last_name = %s, team_name = %s, location = %s,
                    email = %s, is_active = %s, updated_at = CURRENT_TIMESTAMP
                WHERE id = %s
            ''', (
                data['first_name'],
                data['last_name'],
                data['team_name'],
                data['location'],
                data.get('email'),
                data.get('is_active', True),
                analyst_id
            ))
            
            conn.commit()
            cursor.close()
            logger.info(f"Updated analyst profile #{analyst_id}")
            return True
        
        except Exception as e:
            logger.error(f"Error updating analyst profile: {e}")
            if conn:
                conn.rollback()
            return False
        finally:
            if conn:
                self.return_connection(conn)
    
    def delete_analyst_profile(self, analyst_id: int) -> bool:
        """Soft delete an analyst profile (set is_active to False)"""
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                UPDATE analyst_profiles SET is_active = FALSE, updated_at = CURRENT_TIMESTAMP
                WHERE id = %s
            ''', (analyst_id,))
            
            conn.commit()
            cursor.close()
            logger.info(f"Deactivated analyst profile #{analyst_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to deactivate analyst: {e}")
            if conn:
                conn.rollback()
            return False
        finally:
            if conn:
                self.return_connection(conn)
    
    # ============================================================================
    # IPAM OPERATIONS
    # ============================================================================
    
    def get_all_ipam_entries(self) -> List[Dict[str, Any]]:
        """Get all IPAM entries"""
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor(cursor_factory=extras.RealDictCursor)
            
            cursor.execute('''
                SELECT id, network, system_name, vlan, device_type, os, description, comments, 
                       created_at, updated_at
                FROM ipam_entries
                ORDER BY network
            ''')
            
            entries = cursor.fetchall()
            cursor.close()
            return [dict(entry) for entry in entries]
        except Exception as e:
            logger.error(f"Failed to fetch IPAM entries: {e}")
            return []
        finally:
            if conn:
                self.return_connection(conn)
    
    def create_ipam_entry(self, network: str, system_name: str = None, 
                         vlan: int = None, device_type: str = None, os: str = None, 
                         description: str = None, comments: List[Dict[str, Any]] = None) -> Optional[int]:
        """Create a new IPAM entry"""
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            comments_json = json.dumps(comments) if comments else '[]'
            
            cursor.execute('''
                INSERT INTO ipam_entries (network, system_name, vlan, device_type, os, description, comments)
                VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)
                RETURNING id
            ''', (network, system_name, vlan, device_type, os, description, comments_json))
            
            entry_id = cursor.fetchone()[0]
            conn.commit()
            cursor.close()
            logger.info(f"Created IPAM entry #{entry_id}")
            return entry_id
        except Exception as e:
            logger.error(f"Failed to create IPAM entry: {e}")
            if conn:
                conn.rollback()
            return None
        finally:
            if conn:
                self.return_connection(conn)
    
    def update_ipam_entry(self, entry_id: int, network: str = None, 
                         system_name: str = None, vlan: int = None, 
                         device_type: str = None, os: str = None, 
                         description: str = None, comments: List[Dict[str, Any]] = None) -> bool:
        """Update an existing IPAM entry"""
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            # Build dynamic update query
            updates = []
            values = []
            
            if network is not None:
                updates.append('network = %s')
                values.append(network)
            if system_name is not None:
                updates.append('system_name = %s')
                values.append(system_name)
            if vlan is not None:
                updates.append('vlan = %s')
                values.append(vlan)
            if device_type is not None:
                updates.append('device_type = %s')
                values.append(device_type)
            if os is not None:
                updates.append('os = %s')
                values.append(os)
            if description is not None:
                updates.append('description = %s')
                values.append(description)
            if comments is not None:
                updates.append('comments = %s::jsonb')
                values.append(json.dumps(comments))
            
            if not updates:
                return True
            
            updates.append('updated_at = CURRENT_TIMESTAMP')
            values.append(entry_id)
            
            query = f"UPDATE ipam_entries SET {', '.join(updates)} WHERE id = %s"
            cursor.execute(query, values)
            
            conn.commit()
            cursor.close()
            logger.info(f"Updated IPAM entry #{entry_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to update IPAM entry: {e}")
            if conn:
                conn.rollback()
            return False
        finally:
            if conn:
                self.return_connection(conn)
    
    def delete_ipam_entry(self, entry_id: int) -> bool:
        """Delete an IPAM entry"""
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('DELETE FROM ipam_entries WHERE id = %s', (entry_id,))
            
            conn.commit()
            cursor.close()
            logger.info(f"Deleted IPAM entry #{entry_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to delete IPAM entry: {e}")
            if conn:
                conn.rollback()
            return False
        finally:
            if conn:
                self.return_connection(conn)
    
    def bulk_create_ipam_entries(self, entries: List[Dict[str, Any]]) -> Tuple[int, int]:
        """
        Bulk create IPAM entries from Excel import
        Skips entries with duplicate network addresses
        Returns: (success_count, total_count)
        """
        conn = None
        success_count = 0
        skipped_count = 0
        total_count = len(entries)
        
        def _parse_network_field(entry: Dict[str, Any]) -> None:
            """Normalize and extract VLAN or interface information from the 'network' field.

            Examples handled:
            - "010.022.100.0/24 \\ \\ g1/0/0" -> network: "010.022.100.0/24", description adds "Interface g1/0/0"
            - "010.022.100.220 (Vlan1000)" -> network: "010.022.100.220", vlan: 1000
            """
            raw = entry.get('network') or ''
            if not isinstance(raw, str):
                return

            # Remove escape slashes and normalize whitespace
            cleaned = re.sub(r'[\\]+', ' ', raw).strip()

            # Extract VLAN pattern like (Vlan1000) or (VLAN 1000)
            vlan_match = re.search(r'\(\s*vlan\s*#?(\d+)\s*\)', cleaned, flags=re.IGNORECASE)
            if vlan_match:
                try:
                    entry['vlan'] = int(vlan_match.group(1))
                except Exception:
                    pass
                # remove vlan substring
                cleaned = re.sub(r'\(\s*vlan\s*#?\d+\s*\)', '', cleaned, flags=re.IGNORECASE).strip()

            # Look for interface tokens (common formats: g1/0/0, Gi1/0/0, GigabitEthernet1/0/0)
            iface_match = re.search(r'\b(?:g|gi|gigabitethernet|eth|ethernet)[A-Za-z0-9/_-]*[0-9]+(?:/[0-9]+)*\b', cleaned, flags=re.IGNORECASE)
            if iface_match:
                iface = iface_match.group(0).strip()
                # Append to description if present, otherwise set description
                if entry.get('description'):
                    entry['description'] = f"{entry.get('description')} | Interface: {iface}"
                else:
                    entry['description'] = f"Interface: {iface}"
                # remove interface token from cleaned network string
                cleaned = re.sub(re.escape(iface), '', cleaned, flags=re.IGNORECASE).strip()

            # Collapse multiple spaces and remove leftover delimiters
            cleaned = re.sub(r'[;,]+', ' ', cleaned)
            cleaned = re.sub(r'\s{2,}', ' ', cleaned).strip()

            # Final cleaned network
            entry['network'] = cleaned

        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            # Get all existing network addresses
            cursor.execute('SELECT network FROM ipam_entries')
            existing_networks = {row[0].strip().lower() for row in cursor.fetchall() if row[0]}
            
            for entry in entries:
                # Normalize network field and extract VLAN/interface when present
                try:
                    _parse_network_field(entry)
                except Exception:
                    logger.warning(f"Failed to parse network field for entry: {entry}")

                try:
                    network = entry.get('network', '').strip()
                    
                    # Skip if network already exists (case-insensitive comparison)
                    if network and network.lower() in existing_networks:
                        logger.info(f"Skipping duplicate network: {network}")
                        skipped_count += 1
                        continue
                    
                    comments = entry.get('comments', [])
                    if isinstance(comments, str):
                        comments = [{'text': comments, 'timestamp': datetime.now().isoformat(), 'analyst': 'Import'}]
                    
                    vlan_val = entry.get('vlan')
                    if vlan_val:
                        try:
                            vlan_val = int(vlan_val)
                        except (ValueError, TypeError):
                            vlan_val = None
                    
                    cursor.execute('''
                        INSERT INTO ipam_entries (network, system_name, vlan, device_type, os, description, comments)
                        VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)
                    ''', (
                        network,
                        entry.get('system_name'),
                        vlan_val,
                        entry.get('device_type'),
                        entry.get('os'),
                        entry.get('description'),
                        json.dumps(comments)
                    ))
                    
                    # Add to existing networks set to prevent duplicates within the same import
                    existing_networks.add(network.lower())
                    success_count += 1
                except Exception as e:
                    logger.error(f"Failed to insert entry: {e}")
                    continue
            
            conn.commit()
            cursor.close()
            logger.info(f"Bulk import complete: {success_count} added, {skipped_count} skipped (duplicates), {total_count} total")
            return success_count, total_count
        except Exception as e:
            logger.error(f"Failed bulk IPAM creation: {e}")
            if conn:
                conn.rollback()
            return success_count, total_count
        finally:
            if conn:
                self.return_connection(conn)
