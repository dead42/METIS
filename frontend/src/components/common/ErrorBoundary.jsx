import { Component } from 'react'
import { FiAlertTriangle, FiRefreshCw } from 'react-icons/fi'

class ErrorBoundary extends Component {
  constructor(props) {
    super(props)
    this.state = {
      hasError: false,
      error: null,
      errorInfo: null
    }
  }

  static getDerivedStateFromError(error) {
    return { hasError: true }
  }

  componentDidCatch(error, errorInfo) {
    this.setState({
      error,
      errorInfo
    })
  }

  handleReset = () => {
    this.setState({
      hasError: false,
      error: null,
      errorInfo: null
    })
    window.location.href = '/'
  }

  render() {
    if (this.state.hasError) {
      const isDarkMode = document.documentElement.classList.contains('dark')
      
      return (
        <div className={`min-h-screen flex items-center justify-center ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}`}>
          <div className="max-w-2xl mx-auto px-6">
            <div className="card text-center">
              <div className="w-20 h-20 bg-red-500/10 rounded-full flex items-center justify-center mx-auto mb-6">
                <FiAlertTriangle className="text-red-500" size={40} />
              </div>
              
              <h1 className={`text-2xl font-bold mb-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                Something went wrong
              </h1>
              
              <p className={`mb-6 ${isDarkMode ? 'text-gray-200' : 'text-gray-600'}`}>
                We're sorry for the inconvenience. An unexpected error occurred while loading this page.
              </p>
              
              {this.state.error && (
                <div className={`text-left mb-6 p-4 rounded-lg ${isDarkMode ? 'bg-[#0a0a0a] border border-[#2a2a2a]' : 'bg-gray-50 border border-gray-200'}`}>
                  <p className={`text-sm font-mono ${isDarkMode ? 'text-red-400' : 'text-red-600'}`}>
                    {this.state.error.toString()}
                  </p>
                  {process.env.NODE_ENV === 'development' && this.state.errorInfo && (
                    <details className="mt-4">
                      <summary className={`cursor-pointer text-sm font-medium ${isDarkMode ? 'text-gray-200' : 'text-gray-600'}`}>
                        Stack Trace
                      </summary>
                      <pre className={`mt-2 text-xs overflow-auto ${isDarkMode ? 'text-gray-300' : 'text-gray-500'}`}>
                        {this.state.errorInfo.componentStack}
                      </pre>
                    </details>
                  )}
                </div>
              )}
              
              <div className="flex gap-4 justify-center">
                <button
                  onClick={() => window.history.back()}
                  className="btn-secondary"
                >
                  Go Back
                </button>
                <button
                  onClick={this.handleReset}
                  className="btn-primary flex items-center gap-2"
                >
                  <FiRefreshCw />
                  Return to Dashboard
                </button>
              </div>
              
              <p className={`mt-6 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-500'}`}>
                If this problem persists, please contact support or check the browser console for more details.
              </p>
            </div>
          </div>
        </div>
      )
    }

    return this.props.children
  }
}

export default ErrorBoundary
