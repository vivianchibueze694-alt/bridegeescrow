import { useState } from 'react'
import { UserSession, showConnect } from '@stacks/connect'
import { Wallet, LogOut } from 'lucide-react'

interface WalletConnectProps {
  onConnect: () => void
}

export function WalletConnect({ onConnect }: WalletConnectProps) {
  const [isConnecting, setIsConnecting] = useState(false)

  const handleConnect = async () => {
    setIsConnecting(true)
    try {
      await showConnect({
        appDetails: {
          name: 'BridgeEscrow',
          icon: window.location.origin + '/vite.svg',
        },
        redirectTo: '/',
        onFinish: () => {
          onConnect()
          setIsConnecting(false)
        },
        userSession: new UserSession(),
      })
    } catch (error) {
      console.error('Failed to connect wallet:', error)
      setIsConnecting(false)
    }
  }

  return (
    <div className="flex flex-col items-center space-y-4">
      <button
        onClick={handleConnect}
        disabled={isConnecting}
        className="btn-primary flex items-center space-x-2 disabled:opacity-50"
      >
        <Wallet className="h-5 w-5" />
        <span>
          {isConnecting ? 'Connecting...' : 'Connect Stacks Wallet'}
        </span>
      </button>

      <div className="text-center text-sm text-gray-600 max-w-md">
        <p className="mb-2">
          <strong>Supported Wallets:</strong>
        </p>
        <div className="flex justify-center space-x-4 text-xs">
          <span>Leather</span>
          <span>•</span>
          <span>Xverse</span>
          <span>•</span>
          <span>Hiro Wallet</span>
        </div>
      </div>
    </div>
  )
}
