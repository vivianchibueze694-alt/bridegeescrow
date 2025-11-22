import { useState, useEffect } from 'react'
import { UserSession } from '@stacks/connect'
import { FileText, Clock, CheckCircle, AlertTriangle, TrendingUp, Plus } from 'lucide-react'
import { formatDistanceToNow } from 'date-fns'

interface EscrowDashboardProps {
  userSession: UserSession
}

interface Escrow {
  id: number
  buyer: string
  seller: string
  arbitrator: string
  amount: number
  state: number
  createdAt: number
  milestonesCompleted: number
  totalMilestones: number
  disputeReason?: string
}

const STATE_LABELS = {
  0: 'Pending',
  1: 'Funded',
  2: 'Delivered',
  3: 'Completed',
  4: 'Disputed',
  5: 'Refunded',
  6: 'Arbitrated'
}

const STATE_COLORS = {
  0: 'bg-gray-100 text-gray-800',
  1: 'bg-blue-100 text-blue-800',
  2: 'bg-yellow-100 text-yellow-800',
  3: 'bg-green-100 text-green-800',
  4: 'bg-red-100 text-red-800',
  5: 'bg-purple-100 text-purple-800',
  6: 'bg-indigo-100 text-indigo-800'
}

export function EscrowDashboard({ userSession }: EscrowDashboardProps) {
  const [escrows, setEscrows] = useState<Escrow[]>([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    // Mock data for now - in real implementation, this would fetch from contract
    const mockEscrows: Escrow[] = [
      {
        id: 1,
        buyer: 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM',
        seller: 'ST2CY5V39NHDPWSXMW9QDT3HC3GD6Q6XX4CFRK9AG',
        arbitrator: 'ST3NBRSFKX28FQ2ZJ1MAKX58HKHSDGNV5N7R21XCP',
        amount: 1000000,
        state: 1,
        createdAt: Date.now() - 86400000, // 1 day ago
        milestonesCompleted: 1,
        totalMilestones: 3
      },
      {
        id: 2,
        buyer: 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM',
        seller: 'ST2JHG953ZR0EQ8PSVYADAN3ZQ8Y7K9F5ZXN5M5K',
        arbitrator: 'ST3NBRSFKX28FQ2ZJ1MAKX58HKHSDGNV5N7R21XCP',
        amount: 500000,
        state: 4,
        createdAt: Date.now() - 172800000, // 2 days ago
        milestonesCompleted: 0,
        totalMilestones: 1,
        disputeReason: 'Service not delivered as agreed'
      }
    ]

    setTimeout(() => {
      setEscrows(mockEscrows)
      setLoading(false)
    }, 1000)
  }, [])

  const getStateIcon = (state: number) => {
    switch (state) {
      case 0: return <Clock className="h-4 w-4" />
      case 1: return <FileText className="h-4 w-4" />
      case 2: return <TrendingUp className="h-4 w-4" />
      case 3: return <CheckCircle className="h-4 w-4" />
      case 4: return <AlertTriangle className="h-4 w-4" />
      default: return <FileText className="h-4 w-4" />
    }
  }

  if (loading) {
    return (
      <div className="text-center py-12">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600 mx-auto mb-4"></div>
        <p className="text-gray-600">Loading your escrows...</p>
      </div>
    )
  }

  return (
    <div>
      <div className="flex justify-between items-center mb-8">
        <div>
          <h2 className="text-3xl font-bold text-gray-900">Escrow Dashboard</h2>
          <p className="text-gray-600 mt-1">Manage your secure cross-chain transactions</p>
        </div>
        <button className="btn-primary flex items-center space-x-2">
          <Plus className="h-5 w-5" />
          <span>Create Escrow</span>
        </button>
      </div>

      {escrows.length === 0 ? (
        <div className="text-center py-12">
          <FileText className="h-16 w-16 text-gray-400 mx-auto mb-4" />
          <h3 className="text-xl font-medium text-gray-900 mb-2">No escrows yet</h3>
          <p className="text-gray-600 mb-6">Create your first escrow to get started with secure transactions</p>
          <button className="btn-primary">Create Your First Escrow</button>
        </div>
      ) : (
        <div className="grid gap-6">
          {escrows.map((escrow) => (
            <div key={escrow.id} className="card">
              <div className="flex items-center justify-between mb-4">
                <div className="flex items-center space-x-3">
                  <div className={`flex items-center space-x-2 px-3 py-1 rounded-full text-sm font-medium ${STATE_COLORS[escrow.state as keyof typeof STATE_COLORS]}`}>
                    {getStateIcon(escrow.state)}
                    <span>{STATE_LABELS[escrow.state as keyof typeof STATE_LABELS]}</span>
                  </div>
                  <span className="text-sm text-gray-500">ID: {escrow.id}</span>
                </div>
                <span className="text-sm text-gray-500">
                  {formatDistanceToNow(new Date(escrow.createdAt), { addSuffix: true })}
                </span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 mb-4">
                <div>
                  <div className="text-sm text-gray-600">Amount</div>
                  <div className="font-semibold">{(escrow.amount / 1000000).toFixed(2)} sBTC</div>
                </div>
                <div>
                  <div className="text-sm text-gray-600">Progress</div>
                  <div className="font-semibold">
                    {escrow.milestonesCompleted}/{escrow.totalMilestones} milestones
                  </div>
                  <div className="w-full bg-gray-200 rounded-full h-2 mt-1">
                    <div
                      className="bg-blue-600 h-2 rounded-full"
                      style={{ width: `${(escrow.milestonesCompleted / escrow.totalMilestones) * 100}%` }}
                    ></div>
                  </div>
                </div>
                <div>
                  <div className="text-sm text-gray-600">Seller</div>
                  <div className="font-mono text-sm text-gray-900 truncate" title={escrow.seller}>
                    {escrow.seller.slice(0, 6)}...{escrow.seller.slice(-4)}
                  </div>
                </div>
                <div>
                  <div className="text-sm text-gray-600">Arbitrator</div>
                  <div className="font-mono text-sm text-gray-900 truncate" title={escrow.arbitrator}>
                    {escrow.arbitrator.slice(0, 6)}...{escrow.arbitrator.slice(-4)}
                  </div>
                </div>
              </div>

              {escrow.disputeReason && (
                <div className="bg-red-50 border border-red-200 rounded-lg p-3 mb-4">
                  <div className="flex items-start space-x-2">
                    <AlertTriangle className="h-5 w-5 text-red-600 mt-0.5" />
                    <div>
                      <div className="font-medium text-red-800">Dispute Reason</div>
                      <div className="text-sm text-red-700">{escrow.disputeReason}</div>
                    </div>
                  </div>
                </div>
              )}

              <div className="flex space-x-3">
                {escrow.state === 0 && (
                  <button className="btn-primary">Fund Escrow</button>
                )}
                {escrow.state === 1 && (
                  <>
                    <button className="btn-secondary">Complete Milestone</button>
                    <button className="btn-destructive">Dispute</button>
                  </>
                )}
                {escrow.state === 2 && (
                  <button className="btn-primary">Release Funds</button>
                )}
                {escrow.state === 4 && (
                  <button className="btn-secondary">View Arbitration</button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
