import { useState, useEffect } from 'react'
import { UserSession } from '@stacks/connect'
import { Scale, AlertTriangle, CheckCircle, Clock, DollarSign, Users } from 'lucide-react'
import { formatDistanceToNow } from 'date-fns'

interface ArbitratorPanelProps {
  userSession: UserSession
}

interface DisputeCase {
  id: number
  escrowId: number
  buyer: string
  seller: string
  amount: number
  disputeReason: string
  createdAt: number
  challengeDeadline: number
  status: 'pending' | 'resolved' | 'expired'
}

export function ArbitratorPanel({ userSession }: ArbitratorPanelProps) {
  const [disputes, setDisputes] = useState<DisputeCase[]>([])
  const [stakeInfo, setStakeInfo] = useState({
    currentStake: 0,
    reputation: { totalCases: 0, successfulResolutions: 0 }
  })
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    // Mock data for arbitrator panel
    const mockDisputes: DisputeCase[] = [
      {
        id: 1,
        escrowId: 5,
        buyer: 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM',
        seller: 'ST2CY5V39NHDPWSXMW9QDT3HC3GD6Q6XX4CFRK9AG',
        amount: 2000000,
        disputeReason: 'Service delivered but quality below expectations',
        createdAt: Date.now() - 86400000,
        challengeDeadline: Date.now() + 86400000,
        status: 'pending'
      },
      {
        id: 2,
        escrowId: 8,
        buyer: 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM',
        seller: 'ST2JHG953ZR0EQ8PSVYADAN3ZQ8Y7K9F5ZXN5M5K',
        amount: 1500000,
        disputeReason: 'No delivery after payment',
        createdAt: Date.now() - 172800000,
        challengeDeadline: Date.now() - 86400000,
        status: 'resolved'
      }
    ]

    const mockStakeInfo = {
      currentStake: 10000000, // 10 sBTC
      reputation: { totalCases: 15, successfulResolutions: 12 }
    }

    setTimeout(() => {
      setDisputes(mockDisputes)
      setStakeInfo(mockStakeInfo)
      setLoading(false)
    }, 1000)
  }, [])

  const handleResolveDispute = async (disputeId: number, releaseToSeller: boolean) => {
    try {
      // Mock dispute resolution
      await new Promise(resolve => setTimeout(resolve, 1000))

      setDisputes(prev =>
        prev.map(dispute =>
          dispute.id === disputeId
            ? { ...dispute, status: 'resolved' as const }
            : dispute
        )
      )

      alert(`Dispute resolved successfully! Funds ${releaseToSeller ? 'released to seller' : 'refunded to buyer'}.`)

    } catch (error) {
      console.error('Failed to resolve dispute:', error)
      alert('Failed to resolve dispute. Please try again.')
    }
  }

  if (loading) {
    return (
      <div className="text-center py-12">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600 mx-auto mb-4"></div>
        <p className="text-gray-600">Loading arbitrator panel...</p>
      </div>
    )
  }

  return (
    <div>
      <div className="mb-8">
        <h2 className="text-3xl font-bold text-gray-900 flex items-center space-x-2">
          <Scale className="h-8 w-8 text-blue-600" />
          <span>Arbitrator Panel</span>
        </h2>
        <p className="text-gray-600 mt-1">Resolve disputes and maintain trust in the escrow system</p>
      </div>

      {/* Stake and Reputation Overview */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-8">
        <div className="card">
          <div className="flex items-center space-x-3">
            <DollarSign className="h-6 w-6 text-green-600" />
            <div>
              <div className="text-sm text-gray-600">Current Stake</div>
              <div className="text-2xl font-bold text-gray-900">
                {(stakeInfo.currentStake / 1000000).toFixed(2)} sBTC
              </div>
            </div>
          </div>
        </div>

        <div className="card">
          <div className="flex items-center space-x-3">
            <CheckCircle className="h-6 w-6 text-blue-600" />
            <div>
              <div className="text-sm text-gray-600">Success Rate</div>
              <div className="text-2xl font-bold text-gray-900">
                {stakeInfo.reputation.totalCases > 0
                  ? Math.round((stakeInfo.reputation.successfulResolutions / stakeInfo.reputation.totalCases) * 100)
                  : 0}%
              </div>
            </div>
          </div>
        </div>

        <div className="card">
          <div className="flex items-center space-x-3">
            <Users className="h-6 w-6 text-purple-600" />
            <div>
              <div className="text-sm text-gray-600">Total Cases</div>
              <div className="text-2xl font-bold text-gray-900">
                {stakeInfo.reputation.totalCases}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Active Disputes */}
      <div className="mb-8">
        <h3 className="text-xl font-semibold text-gray-900 mb-6">Active Disputes</h3>

        {disputes.filter(d => d.status === 'pending').length === 0 ? (
          <div className="text-center py-12">
            <Scale className="h-16 w-16 text-gray-400 mx-auto mb-4" />
            <h4 className="text-lg font-medium text-gray-900 mb-2">No Active Disputes</h4>
            <p className="text-gray-600">All disputes have been resolved or are waiting for challenges.</p>
          </div>
        ) : (
          <div className="space-y-6">
            {disputes.filter(d => d.status === 'pending').map((dispute) => (
              <div key={dispute.id} className="card border-l-4 border-l-red-500">
                <div className="flex items-center justify-between mb-4">
                  <div className="flex items-center space-x-3">
                    <div className="bg-red-100 p-2 rounded-lg">
                      <AlertTriangle className="h-5 w-5 text-red-600" />
                    </div>
                    <div>
                      <h4 className="font-semibold text-gray-900">Dispute #{dispute.id}</h4>
                      <p className="text-sm text-gray-600">Escrow #{dispute.escrowId}</p>
                    </div>
                  </div>
                  <div className="flex items-center space-x-2 text-sm text-gray-500">
                    <Clock className="h-4 w-4" />
                    <span>
                      {formatDistanceToNow(new Date(dispute.challengeDeadline), { addSuffix: true })}
                    </span>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-4">
                  <div>
                    <div className="text-sm text-gray-600">Amount</div>
                    <div className="font-semibold text-lg">{(dispute.amount / 1000000).toFixed(2)} sBTC</div>
                  </div>
                  <div>
                    <div className="text-sm text-gray-600">Parties</div>
                    <div className="space-y-1">
                      <div className="text-sm">
                        <span className="font-medium">Buyer:</span>
                        <span className="font-mono ml-1">{dispute.buyer.slice(0, 8)}...{dispute.buyer.slice(-6)}</span>
                      </div>
                      <div className="text-sm">
                        <span className="font-medium">Seller:</span>
                        <span className="font-mono ml-1">{dispute.seller.slice(0, 8)}...{dispute.seller.slice(-6)}</span>
                      </div>
                    </div>
                  </div>
                </div>

                <div className="bg-gray-50 rounded-lg p-4 mb-4">
                  <h5 className="font-medium text-gray-900 mb-2">Dispute Reason</h5>
                  <p className="text-gray-700">{dispute.disputeReason}</p>
                </div>

                <div className="bg-yellow-50 border border-yellow-200 rounded-lg p-4 mb-4">
                  <div className="flex items-start space-x-3">
                    <AlertTriangle className="h-5 w-5 text-yellow-600 mt-0.5" />
                    <div className="text-sm">
                      <div className="font-medium text-yellow-800">Arbitration Guidelines</div>
                      <ul className="text-yellow-700 mt-1 space-y-1">
                        <li>• Review evidence from both parties</li>
                        <li>• Consider contract terms and delivery</li>
                        <li>• Make fair and impartial decision</li>
                        <li>• Arbitration fee: 1% of escrow amount</li>
                      </ul>
                    </div>
                  </div>
                </div>

                <div className="flex space-x-3">
                  <button
                    onClick={() => handleResolveDispute(dispute.id, true)}
                    className="btn-primary flex-1"
                  >
                    Release to Seller
                  </button>
                  <button
                    onClick={() => handleResolveDispute(dispute.id, false)}
                    className="btn-secondary flex-1"
                  >
                    Refund to Buyer
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Dispute History */}
      <div>
        <h3 className="text-xl font-semibold text-gray-900 mb-6">Dispute History</h3>

        <div className="space-y-4">
          {disputes.filter(d => d.status !== 'pending').map((dispute) => (
            <div key={dispute.id} className="card opacity-75">
              <div className="flex items-center justify-between">
                <div className="flex items-center space-x-3">
                  <div className={`p-2 rounded-lg ${dispute.status === 'resolved' ? 'bg-green-100' : 'bg-gray-100'}`}>
                    {dispute.status === 'resolved' ? (
                      <CheckCircle className="h-5 w-5 text-green-600" />
                    ) : (
                      <Clock className="h-5 w-5 text-gray-600" />
                    )}
                  </div>
                  <div>
                    <div className="font-semibold text-gray-900">
                      Dispute #{dispute.id} - {dispute.status === 'resolved' ? 'Resolved' : 'Expired'}
                    </div>
                    <div className="text-sm text-gray-600">
                      Escrow #{dispute.escrowId} • {(dispute.amount / 1000000).toFixed(2)} sBTC
                    </div>
                  </div>
                </div>
                <div className="text-sm text-gray-500">
                  {formatDistanceToNow(new Date(dispute.createdAt), { addSuffix: true })}
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
