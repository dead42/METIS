import { useState, useRef } from 'react';
import { useAuth } from '../../contexts/AuthContext';
import { EyeIcon, EyeSlashIcon } from '@heroicons/react/24/outline';
import { useTheme } from '../../contexts/ThemeContext';

export default function LoginModal({ onClose, onShowRegister, onShowPasswordChange, standalone = false }) {
  const { isDarkMode } = useTheme();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  // Synchronous double-submit guard — React state lags by a render so a fast
  // double-click can fire two POST /auth/login requests before `loading` is true.
  const submittingRef = useRef(false);
  const { login } = useAuth();

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (submittingRef.current) return;
    submittingRef.current = true;
    setError('');
    setLoading(true);

    try {
      const result = await login(email, password);

      if (result.success) {
        // Check if user must change password
        if (result.data?.must_change_password) {
          onClose();
          onShowPasswordChange?.();
        } else {
          onClose();
        }
      } else {
        setError(result.error);
      }
    } finally {
      setLoading(false);
      submittingRef.current = false;
    }
  };

  const containerClass = standalone 
    ? `rounded-2xl p-10 w-full border backdrop-blur-xl transition-all duration-300 ${
        isDarkMode 
          ? 'bg-gray-900/90 border-amber-500/20 shadow-[0_0_40px_rgba(212,160,23,0.08)]' 
          : 'bg-white/90 border-amber-300/30 shadow-[0_0_40px_rgba(212,160,23,0.1)]'
      }`
    : "bg-gray-900/95 backdrop-blur-md rounded-2xl p-10 max-w-md w-full mx-4 border border-gray-700/50 shadow-2xl";

  const textColorClass = isDarkMode ? 'text-white' : 'text-gray-900';
  const subtextColorClass = isDarkMode ? 'text-gray-400' : 'text-gray-600';

  const content = (
    <div className={containerClass}>
      {!standalone && (
        <div className="text-center mb-8">
          <img src="/assets/metis-logo.svg" alt="METIS" className="w-20 h-20 mx-auto mb-4 drop-shadow-lg" />
          <h2 className={`text-3xl font-bold ${textColorClass} mb-2`}>METIS</h2>
          <p className={`text-sm ${subtextColorClass}`}>Sign in to your account</p>
        </div>
      )}
        
      <form onSubmit={handleSubmit} className="space-y-5">
        <div>
          <label htmlFor="email" className={`label-text ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
            Email Address
          </label>
          <input
            type="email"
            id="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className={`input-field ${isDarkMode ? 'bg-gray-800 border-gray-700 text-white' : 'bg-white border-gray-300 text-gray-900'}`}
            placeholder="analyst@example.com"
            required
            autoFocus
          />
        </div>

        <div>
          <label htmlFor="password" className={`label-text ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
            Password
          </label>
          <div className="relative">
            <input
              type={showPassword ? 'text' : 'password'}
              id="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className={`input-field pr-10 ${isDarkMode ? 'bg-gray-800 border-gray-700 text-white' : 'bg-white border-gray-300 text-gray-900'}`}
              placeholder="Enter your password"
              required
            />
            <button
              type="button"
              onClick={() => setShowPassword(!showPassword)}
              className={`absolute right-3 top-1/2 -translate-y-1/2 transition-all duration-200 hover:scale-110 ${
                isDarkMode ? 'text-gray-400 hover:text-gray-300' : 'text-gray-500 hover:text-gray-700'
              }`}
            >
              {showPassword ? (
                <EyeSlashIcon className="h-5 w-5" />
              ) : (
                <EyeIcon className="h-5 w-5" />
              )}
            </button>
          </div>
        </div>

        {error && (
          <div className="p-4 bg-red-500/10 border border-red-500/50 rounded-xl text-red-500 text-sm font-medium animate-fadeIn backdrop-blur-sm">
            {error}
          </div>
        )}

        <div className="pt-2">
          <button
            type="submit"
            disabled={loading}
            className="w-full btn-primary py-3 text-lg font-semibold shadow-lg hover:shadow-glow-teal disabled:opacity-50 disabled:cursor-not-allowed"
          >
            {loading ? (
              <span className="flex items-center justify-center gap-2">
                <div className="spinner-small"></div>
                Signing in...
              </span>
            ) : (
              'Sign In'
            )}
          </button>
        </div>
      </form>

      {onShowRegister && (
        <div className={`mt-6 pt-6 border-t ${isDarkMode ? 'border-gray-700/50' : 'border-gray-200'} text-center`}>
          <p className={`text-sm ${subtextColorClass}`}>
            Don't have an account?{' '}
            <button
              onClick={onShowRegister}
              className="text-amber-400 hover:text-amber-300 font-semibold transition-colors hover:underline underline-offset-4"
            >
              Request Access
            </button>
          </p>
        </div>
      )}
    </div>
  );

  if (standalone) {
    return content;
  }

  return (
    <div className="fixed inset-0 flex items-center justify-center z-50 animate-fadeIn">
      {/* Video Background */}
      <video
        autoPlay
        loop
        muted
        playsInline
        className="absolute inset-0 w-full h-full object-cover"
      >
        <source src="/assets/login-background.mp4" type="video/mp4" />
      </video>
      
      {/* Dark overlay for better readability */}
      <div className="absolute inset-0 bg-black/70 backdrop-blur-sm"></div>
      
      {/* Content on top of video */}
      <div className="relative z-10 animate-scaleIn">
        {content}
      </div>
    </div>
  );
}
