import { useState } from 'react';
import { useTheme } from '../../contexts/ThemeContext';
import LoginModal from './LoginModal';
import RegistrationModal from './RegistrationModal';
import { FiMoon, FiSun } from 'react-icons/fi';
import toast from 'react-hot-toast';

export default function LoginPage({ onShowPasswordChange }) {
  const { isDarkMode, toggleTheme } = useTheme();
  const [showRegistration, setShowRegistration] = useState(false);

  const handleRegistrationSuccess = () => {
    toast.success('Registration submitted! Your request is pending approval.');
    setShowRegistration(false);
  };

  return (
    <div className="min-h-screen flex items-center justify-center relative overflow-hidden">
      {/* Video Background */}
      <video
        autoPlay
        muted
        loop
        playsInline
        className="absolute inset-0 w-full h-full object-cover"
      >
        <source src="/assets/login-background-5.mp4" type="video/mp4" />
      </video>
      
      {/* Subtle gradient overlay with vignette */}
      <div className="absolute inset-0 bg-gradient-to-br from-black/40 via-black/20 to-black/40"></div>
      <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_center,transparent_0%,rgba(0,0,0,0.25)_100%)]"></div>
      
      {/* Floating golden particles */}
      <div className="absolute inset-0 pointer-events-none">
        <div className="absolute top-[10%] left-[15%] w-1.5 h-1.5 bg-amber-400/60 rounded-full animate-float-slow"></div>
        <div className="absolute top-[20%] right-[20%] w-2 h-2 bg-amber-300/40 rounded-full animate-float-medium" style={{ animationDelay: '1s' }}></div>
        <div className="absolute top-[60%] left-[10%] w-1 h-1 bg-teal-400/50 rounded-full animate-float-slow" style={{ animationDelay: '2s' }}></div>
        <div className="absolute top-[70%] right-[15%] w-1.5 h-1.5 bg-yellow-400/40 rounded-full animate-float-medium" style={{ animationDelay: '0.5s' }}></div>
        <div className="absolute top-[40%] left-[5%] w-1 h-1 bg-amber-500/30 rounded-full animate-float-slow" style={{ animationDelay: '3s' }}></div>
        <div className="absolute top-[30%] right-[8%] w-2 h-2 bg-teal-300/30 rounded-full animate-float-medium" style={{ animationDelay: '1.5s' }}></div>
        <div className="absolute top-[85%] left-[40%] w-1 h-1 bg-amber-400/40 rounded-full animate-float-slow" style={{ animationDelay: '4s' }}></div>
        <div className="absolute top-[15%] left-[60%] w-1.5 h-1.5 bg-yellow-300/30 rounded-full animate-float-medium" style={{ animationDelay: '2.5s' }}></div>
        <div className="absolute top-[50%] right-[30%] w-1 h-1 bg-amber-300/50 rounded-full animate-float-slow" style={{ animationDelay: '0.8s' }}></div>
        <div className="absolute top-[75%] left-[70%] w-1.5 h-1.5 bg-teal-400/35 rounded-full animate-float-medium" style={{ animationDelay: '3.5s' }}></div>
      </div>

      {/* Theme toggle button */}
      <button
        onClick={toggleTheme}
        className={`fixed top-6 right-6 p-3 rounded-xl transition-all z-50 backdrop-blur-md ${
          isDarkMode 
            ? 'bg-white/10 text-white hover:bg-white/20 border border-white/20' 
            : 'bg-black/10 text-white hover:bg-black/20 border border-white/30 shadow-lg'
        }`}
        title={isDarkMode ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
      >
        {isDarkMode ? <FiSun size={20} /> : <FiMoon size={20} />}
      </button>

      {/* Centered content */}
      <div className="relative z-10 w-full max-w-md mx-4 flex flex-col items-center animate-fadeIn">
        
        {/* Logo with ambient glow */}
        <div className="relative mb-8 animate-scaleIn">
          {/* Ambient golden glow behind logo */}
          <div className="absolute inset-0 -m-4 bg-amber-500/15 rounded-full blur-2xl animate-pulse-glow"></div>
          <div className="absolute inset-0 -m-2 bg-amber-400/10 rounded-full blur-xl animate-pulse-glow" style={{ animationDelay: '1s' }}></div>
          
          {/* Rotating ring */}
          <div className="absolute -inset-3 animate-spin-very-slow">
            <svg viewBox="0 0 120 120" className="w-full h-full">
              <circle cx="60" cy="60" r="56" fill="none" stroke="url(#ringGrad)" strokeWidth="0.5" strokeDasharray="4 8" opacity="0.4"/>
              <defs>
                <linearGradient id="ringGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                  <stop offset="0%" stopColor="#D4A017"/>
                  <stop offset="50%" stopColor="#FFD700"/>
                  <stop offset="100%" stopColor="#B8860B"/>
                </linearGradient>
              </defs>
            </svg>
          </div>
          
          <img 
            src="/assets/metis-logo.svg" 
            alt="METIS" 
            className="w-28 h-28 relative drop-shadow-[0_0_25px_rgba(212,160,23,0.3)] hover:drop-shadow-[0_0_35px_rgba(212,160,23,0.5)] transition-all duration-500 hover:scale-105" 
          />
        </div>

        {/* App name with gold gradient text */}
        <h1 className="text-4xl font-bold mb-1 tracking-wide animate-fadeIn bg-gradient-to-r from-amber-200 via-yellow-100 to-amber-200 bg-clip-text text-transparent drop-shadow-sm" style={{ animationDelay: '0.1s' }}>
          METIS
        </h1>
        <div className="w-16 h-0.5 bg-gradient-to-r from-transparent via-amber-500/50 to-transparent mb-8 animate-fadeIn" style={{ animationDelay: '0.2s' }}></div>
        
        {/* Login/Registration card */}
        <div className="w-full animate-fadeIn" style={{ animationDelay: '0.15s' }}>
          <div className="transform hover:scale-[1.01] transition-all duration-300">
            {!showRegistration ? (
              <LoginModal 
                onClose={() => {}} 
                onShowRegister={() => setShowRegistration(true)}
                onShowPasswordChange={onShowPasswordChange}
                standalone={true}
              />
            ) : (
              <div className="animate-scaleIn">
                <RegistrationModal 
                  onClose={() => setShowRegistration(false)}
                  onSuccess={handleRegistrationSuccess}
                  standalone={true}
                />
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Footer */}
      <div className="absolute bottom-6 left-0 right-0 text-center text-xs text-gray-500/70 animate-fadeIn" style={{ animationDelay: '0.5s' }}>
        <p>&copy; 2026 METIS. All rights reserved.</p>
      </div>
    </div>
  );
}
