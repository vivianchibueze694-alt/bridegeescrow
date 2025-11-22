import { useState } from 'react'
import { UserSession, AppConfig } from '@stacks/connect'
import { Header } from './components/Header'
import { WalletConnect } from './components/WalletConnect'
import { EscrowDashboard } from './components/EscrowDashboard'
import { CreateEscrow } from './components/CreateEscrow'
import { ArbitratorPanel } from './components/ArbitratorPanel'
import { AnalyticsDashboard } from './components/AnalyticsDashboard'

function App() {
  const [userSession, setUserSession] = useState<UserSession | null>(null)
  const [currentView, setCurrentView] = useState<'dashboard' | 'create' | 'arbitrate' | 'analytics'>('dashboard')

  const appConfig = new AppConfig(['store_write', 'publish_data'])
  const session = new UserSession({ appConfig })

  const handleConnect = () => {
    if (session.isSignInPending()) {
      session.handlePendingSignIn().then((userSession) => {
        setUserSession(userSession)
      })
    } else if (session.isUserSignedIn()) {
      setUserSession(session)
    } else {
      session.redirectToSignIn()
    }
  }

  const handleDisconnect = () => {
    session.signUserOut()
    setUserSession(null)
  }

  if (!userSession) {
    return (
      <div className="min-h-screen bg-gradient-to-br from-blue-50 to-indigo-100">
        <Header />
        <main className="container mx-auto px-4 py-8">
          <div className="max-w-2xl mx-auto text-center">
            <h1 className="text-4xl font-bold text-gray-900 mb-6">
              BridgeEscrow
            </h1>
            <p className="text-xl text-gray-600 mb-8">
              Secure cross-chain escrow for BTC payments with milestone-based releases
            </p>
            <div className="bg-white rounded-lg shadow-lg p-8">
              <h2 className="text-2xl font-semibold mb-4">Connect Your Wallet</h2>
              <p className="text-gray-600 mb-6">
                Connect your Stacks wallet to manage escrows, handle disputes, and participate in secure transactions.
              </p>
              <WalletConnect onConnect={handleConnect} />
            </div>
          </div>
        </main>
      </div>
    )
  }

  return (
    <div className="min-h-screen bg-gray-50">
      <Header />
      <nav className="bg-white shadow-sm border-b">
        <div className="container mx-auto px-4">
          <div className="flex space-x-8">
            <button
              onClick={() => setCurrentView('dashboard')}
              className={`py-4 px-2 border-b-2 font-medium text-sm ${
                currentView === 'dashboard'
                  ? 'border-blue-500 text-blue-600'
                  : 'border-transparent text-gray-500 hover:text-gray-700'
              }`}
            >
              Dashboard
            </button>
            <button
              onClick={() => setCurrentView('create')}
              className={`py-4 px-2 border-b-2 font-medium text-sm ${
                currentView === 'create'
                  ? 'border-blue-500 text-blue-600'
                  : 'border-transparent text-gray-500 hover:text-gray-700'
              }`}
            >
              Create Escrow
            </button>
            <button
              onClick={() => setCurrentView('arbitrate')}
              className={`py-4 px-2 border-b-2 font-medium text-sm ${
                currentView === 'arbitrate'
                  ? 'border-blue-500 text-blue-600'
                  : 'border-transparent text-gray-500 hover:text-gray-700'
              }`}
            >
              Arbitrator Panel
            </button>
            <button
              onClick={() => setCurrentView('analytics')}
              className={`py-4 px-2 border-b-2 font-medium text-sm ${
                currentView === 'analytics'
                  ? 'border-blue-500 text-blue-600'
                  : 'border-transparent text-gray-500 hover:text-gray-700'
              }`}
            >
              Analytics
            </button>
          </div>
        </div>
      </nav>

      <main className="container mx-auto px-4 py-8">
        {currentView === 'dashboard' && <EscrowDashboard userSession={userSession} />}
        {currentView === 'create' && <CreateEscrow userSession={userSession} />}
        {currentView === 'arbitrate' && <ArbitratorPanel userSession={userSession} />}
        {currentView === 'analytics' && <AnalyticsDashboard userSession={userSession} />}
      </main>
    </div>
  )
}

export default App
