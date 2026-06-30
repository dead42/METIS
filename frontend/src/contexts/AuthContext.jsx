import { createContext, useContext, useState, useEffect, useCallback, useRef } from 'react';
import toast from 'react-hot-toast';
import api from '../api/client';

const AuthContext = createContext(null);

// One BroadcastChannel per tab, shared by every AuthProvider mount. Used to
// keep tabs in sync when the user logs in or out somewhere else.
let authChannel = null;
if (typeof BroadcastChannel !== 'undefined') {
  try { authChannel = new BroadcastChannel('auth'); } catch { authChannel = null; }
}

export const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const [showInactivityWarning, setShowInactivityWarning] = useState(false);
  const lastActivityRef = useRef(Date.now());
  const inactivityTimerRef = useRef(null);
  const warningTimerRef = useRef(null);

  // Update last activity timestamp
  const updateActivity = useCallback(() => {
    lastActivityRef.current = Date.now();
    setShowInactivityWarning(false);
  }, []);

  const checkAuth = useCallback(async () => {
    try {
      const response = await api.get('/auth/me');
      setUser(response.data);
      updateActivity();
      window.dispatchEvent(new CustomEvent('auth:login'));
    } catch (error) {
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, [updateActivity]);

  // Inactivity logout handler
  const handleInactivityLogout = useCallback(async () => {
    try {
      await api.post('/auth/logout');
    } catch (error) {
      // Silent logout on error
    } finally {
      setUser(null);
      setShowInactivityWarning(false);
      // App listens for this and clears the React Query cache (provider lives below us).
      window.dispatchEvent(new CustomEvent('auth:inactivity-logout'));
    }
  }, []);

  // Setup inactivity tracking
  useEffect(() => {
    if (!user) {
      if (inactivityTimerRef.current) clearInterval(inactivityTimerRef.current);
      if (warningTimerRef.current) clearTimeout(warningTimerRef.current);
      return;
    }

    const timeout = user.inactivity_timeout || 1800000; // Default 30 min
    // Warning duration: 10% of timeout, capped at 60 seconds
    const warningDurationMs = Math.min(60000, timeout * 0.1);

    const checkInactivity = () => {
      const elapsed = Date.now() - lastActivityRef.current;
      const timeUntilLogout = timeout - elapsed;

      if (timeUntilLogout <= 0) {
        handleInactivityLogout();
      } else if (timeUntilLogout <= warningDurationMs) {
        setShowInactivityWarning(prev => {
          if (!prev) return true;
          return prev;
        });
      }
    };

    // Check for inactivity every 5 seconds
    inactivityTimerRef.current = setInterval(checkInactivity, 5000);

    // Also check when tab becomes visible again (browsers freeze timers in hidden tabs)
    const handleVisibilityChange = () => {
      if (!document.hidden) {
        checkInactivity();
      }
    };
    document.addEventListener('visibilitychange', handleVisibilityChange);

    return () => {
      if (inactivityTimerRef.current) clearInterval(inactivityTimerRef.current);
      if (warningTimerRef.current) clearTimeout(warningTimerRef.current);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, [user, handleInactivityLogout]);

  // Track user activity events (intentional interactions only — no mousemove)
  useEffect(() => {
    if (!user) return;

    const activityEvents = ['mousedown', 'keydown', 'scroll', 'touchstart', 'click'];
    
    // Throttle activity updates to avoid excessive calls
    let throttleTimeout = null;
    const throttledUpdateActivity = () => {
      if (throttleTimeout) return;
      throttleTimeout = setTimeout(() => {
        updateActivity();
        throttleTimeout = null;
      }, 1000);
    };

    activityEvents.forEach(event => {
      window.addEventListener(event, throttledUpdateActivity, { passive: true });
    });

    return () => {
      activityEvents.forEach(event => {
        window.removeEventListener(event, throttledUpdateActivity);
      });
      if (throttleTimeout) clearTimeout(throttleTimeout);
    };
  }, [user, updateActivity]);

  // Check if user is logged in on mount
  useEffect(() => {
    checkAuth();
  }, [checkAuth]);

  // Listen for unauthorized events from API client + cross-tab auth changes.
  useEffect(() => {
    const handleUnauthorized = () => {
      setUser(null);
    };

    const handleChannelMessage = (event) => {
      const data = event?.data || {};
      if (data.type === 'logout') {
        // Another tab just logged out — drop our local user so the UI follows.
        setUser(null);
        window.dispatchEvent(new CustomEvent('auth:logout'));
      } else if (data.type === 'login') {
        // Another tab just logged in. Fetch our own /auth/me to pick up the cookie.
        checkAuth();
      }
    };

    window.addEventListener('auth:unauthorized', handleUnauthorized);
    if (authChannel) {
      authChannel.addEventListener('message', handleChannelMessage);
    }
    return () => {
      window.removeEventListener('auth:unauthorized', handleUnauthorized);
      if (authChannel) {
        authChannel.removeEventListener('message', handleChannelMessage);
      }
    };
  }, [checkAuth]);

  // Heartbeat: re-validate the session against /auth/me every 60s so admin
  // revocation / password resets propagate without waiting for the next API call.
  useEffect(() => {
    if (!user) return undefined;
    const intervalId = setInterval(async () => {
      if (document.hidden) return; // skip while tab is in background
      try {
        const r = await api.get('/auth/me');
        if (r?.data?.id) {
          // Refresh local snapshot in case admin flag / timeout changed.
          setUser(prev => (prev ? { ...prev, ...r.data } : prev));
        }
      } catch (err) {
        if (err?.response?.status === 401) {
          setUser(null);
          window.dispatchEvent(new CustomEvent('auth:unauthorized'));
        }
      }
    }, 60000);
    return () => clearInterval(intervalId);
  }, [user]);

  const login = async (email, password) => {
    try {
      const formData = new FormData();
      formData.append('email', email);
      formData.append('password', password);
      
      const response = await api.post('/auth/login', formData, {
        headers: {
          'Content-Type': 'multipart/form-data',
        },
      });
      
      setUser(response.data.analyst);
      window.dispatchEvent(new CustomEvent('auth:login'));
      if (authChannel) {
        try { authChannel.postMessage({ type: 'login', at: Date.now() }); } catch (_) {}
      }
      return { success: true, data: response.data.analyst };
    } catch (error) {
      return { 
        success: false, 
        error: error.response?.data?.detail || error.response?.data?.error || 'Login failed' 
      };
    }
  };

  const register = async (formData) => {
    try {
      const data = new FormData();
      Object.keys(formData).forEach(key => {
        data.append(key, formData[key]);
      });
      
      const response = await api.post('/auth/register', data, {
        headers: {
          'Content-Type': 'multipart/form-data',
        },
      });
      
      return { success: true, message: response.data.message };
    } catch (error) {
      return { 
        success: false, 
        error: error.response?.data?.detail || 'Registration failed' 
      };
    }
  };

  const changePassword = async (currentPassword, newPassword) => {
    try {
      const formData = new FormData();
      formData.append('current_password', currentPassword);
      formData.append('new_password', newPassword);
      
      const response = await api.post('/auth/change-password', formData, {
        headers: {
          'Content-Type': 'multipart/form-data',
        },
      });
      
      // Re-fetch user data to get updated must_change_password flag
      await checkAuth();
      
      return { success: true, message: response.data.message };
    } catch (error) {
      return { 
        success: false, 
        error: error.response?.data?.detail || 'Password change failed' 
      };
    }
  };

  const logout = async () => {
    let serverError = null;
    try {
      await api.post('/auth/logout');
    } catch (error) {
      // Surface the failure but still clear local state — a stuck "logged in"
      // UI is worse than a brief warning toast, and the cookie is gone either way.
      serverError = error;
      const msg = error?.response?.data?.detail || error?.message || 'Logout request failed';
      try { toast.error(`Logged out locally — ${msg}`); } catch (_) {}
      // eslint-disable-next-line no-console
      console.warn('Logout request failed', error);
    } finally {
      setUser(null);
      // App listens for this and clears the React Query cache (provider lives below us).
      window.dispatchEvent(new CustomEvent('auth:logout'));
      if (authChannel) {
        try { authChannel.postMessage({ type: 'logout', at: Date.now() }); } catch (_) {}
      }
    }
    return { success: !serverError };
  };

  const logoutAllDevices = async () => {
    try {
      const { data } = await api.post('/auth/logout-all-devices');
      try { toast.success(`Signed out of ${data?.sessions_revoked ?? 0} other device(s)`); } catch (_) {}
      return { success: true, revoked: data?.sessions_revoked ?? 0 };
    } catch (error) {
      return { success: false, error: error?.response?.data?.detail || 'Failed to sign out other devices' };
    }
  };

  const updateInactivityTimeout = async (timeoutMs) => {
    try {
      const formData = new FormData();
      formData.append('timeout', timeoutMs.toString());
      
      await api.put('/auth/inactivity-timeout', formData, {
        headers: {
          'Content-Type': 'multipart/form-data',
        },
      });
      
      // Update local user state
      setUser(prev => prev ? { ...prev, inactivity_timeout: timeoutMs } : null);
      
      return { success: true };
    } catch (error) {
      return { 
        success: false, 
        error: error.response?.data?.detail || 'Failed to update timeout' 
      };
    }
  };

  const dismissInactivityWarning = useCallback(() => {
    updateActivity();
    setShowInactivityWarning(false);
  }, [updateActivity]);

  return (
    <AuthContext.Provider value={{ 
      user, 
      loading, 
      login, 
      register, 
      changePassword, 
      logout,
      logoutAllDevices,
      checkAuth,
      showInactivityWarning,
      dismissInactivityWarning,
      updateInactivityTimeout
    }}>
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
