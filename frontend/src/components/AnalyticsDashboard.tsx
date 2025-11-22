import { useState, useEffect } from 'react'
import { UserSession } from '@stacks/connect'
import { BarChart3, TrendingUp, DollarSign, Users, Shield, Clock, CheckCircle, AlertTriangle } from 'lucide-react'

interface AnalyticsDashboardProps {
  userSession: UserSession
}

interface AnalyticsData {
  totalEscrows: number
  totalVolume: number
  activeEscrows: number
  completedEscrows: number
  disputedEscrows: number
  successRate: number
  averageEscrowValue: number
  totalFeesCollected: number
  arbitratorsActive: number
  averageResolutionTime: number
  platformHealth: {
    circuitBreaker: boolean
    emergencyPause: boolean
    lastSecurityEvent: number
  }
}

export function AnalyticsDashboard({ userSession }: AnalyticsDashboardProps) {
  const [analytics, setAnalytics] = useState<AnalyticsData>({
    totalEscrows: 0,
    totalVolume: 0,
    activeEscrows: 0,
    completedEscrows: 0,
    disputedEscrows: 0,
    successRate: 0,
    averageEscrowValue: 0,
    totalFeesCollected: 0,
    arbitratorsActive: 0,
    averageResolutionTime: 0,
    platformHealth: {
      circuitBreaker: false,
      emergencyPause: false,
      lastSecurityEvent: 0
    }
  })
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    // Mock analytics data
    const mockAnalytics: AnalyticsData = {
      totalEscrows: 1247,
      totalVolume: 2500000000, // 2,500 sBTC
      activeEscrows: 89,
      completedEscrows: 1123,
      disputedEscrows: 35,
      successRate: 94.7,
      averageEscrowValue: 2000000, // 2 sBTC
      totalFeesCollected: 62500000, // 62.5 sBTC
      arbitratorsActive: 23,
      averageResolutionTime: 2.3, // days
      platformHealth: {
        circuitBreaker: false,
        emergencyPause: false,
        lastSecurityEvent: Date.now() - 86400000 * 7 // 7 days ago
      }
    }

    setTimeout(() => {
      setAnalytics(mockAnalytics)
      setLoading(false)
    }, 1000)
  }, [])

  const stats = [
    {
      label: 'Total Escrows',
      value: analytics.totalEscrows.toLocaleString(),
      icon: BarChart3,
      color: 'text-blue-600',
      bgColor: 'bg-blue-100',
      change: '+12%'
    },
    {
      label: 'Total Volume',
      value: `${(analytics.totalVolume / 1000000).toFixed(1)} sBTC`,
      icon: DollarSign,
      color: 'text-green-600',
      bgColor: 'bg-green-100',
      change: '+8%'
    },
    {
      label: 'Success Rate',
      value: `${analytics.successRate}%`,
      icon: CheckCircle,
      color: 'text-green-600',
      bgColor: 'bg-green-100',
      change: '+2%'
    },
    {
      label: 'Active Arbitrators',
      value: analytics.arbitratorsActive.toString(),
      icon: Users,
      color: 'text-purple-600',
      bgColor: 'bg-purple-100',
      change: '+5%'
    }
  ]

  const formatTimeAgo = (timestamp: number) => {
    const days = Math.floor((Date.now() - timestamp) / (1000 * 60 * 60 * 24))
    return `${days} days ago`
  }

  if (loading) {
    return (
      <div className="text-center py-12">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600 mx-auto mb-4"></div>
        <p className="text-gray-600">Loading analytics...</p>
      </div>
    )
  }

  return (
    <div>
      <div className="mb-8">
        <h2 className="text-3xl font-bold text-gray-900 flex items-center space-x-2">
          <BarChart3 className="h-8 w-8 text-blue-600" />
          <span>BridgeEscrow Analytics</span>
        </h2>
        <p className="text-gray-600 mt-1">Platform performance and security metrics</p>
      </div>

      {/* Key Metrics */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 mb-8">
        {stats.map((stat, index) => (
          <div key={index} className="card">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm font-medium text-gray-600">{stat.label}</p>
                <p className="text-2xl font-bold text-gray-900">{stat.value}</p>
                <p className={`text-sm ${stat.change.startsWith('+') ? 'text-green-600' : 'text-red-600'}`}>
                  {stat.change} from last month
                </p>
              </div>
              <div className={`p-3 rounded-full ${stat.bgColor}`}>
                <stat.icon className={`h-6 w-6 ${stat.color}`} />
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* Detailed Analytics */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
        {/* Escrow Status Breakdown */}
        <div className="card">
          <h3 className="text-lg font-semibold mb-6 flex items-center">
            <TrendingUp className="h-5 w-5 mr-2 text-blue-600" />
            Escrow Status Breakdown
          </h3>

          <div className="space-y-4">
            <div>
              <div className="flex justify-between text-sm mb-1">
                <span>Active Escrows</span>
                <span>{analytics.activeEscrows}</span>
              </div>
              <div className="w-full bg-gray-200 rounded-full h-2">
                <div
                  className="bg-blue-600 h-2 rounded-full"
                  style={{ width: `${(analytics.activeEscrows / analytics.totalEscrows) * 100}%` }}
                ></div>
              </div>
            </div>

            <div>
              <div className="flex justify-between text-sm mb-1">
                <span>Completed Escrows</span>
                <span>{analytics.completedEscrows}</span>
              </div>
              <div className="w-full bg-gray-200 rounded-full h-2">
                <div
                  className="bg-green-600 h-2 rounded-full"
                  style={{ width: `${(analytics.completedEscrows / analytics.totalEscrows) * 100}%` }}
                ></div>
              </div>
            </div>

            <div>
              <div className="flex justify-between text-sm mb-1">
                <span>Disputed Escrows</span>
                <span>{analytics.disputedEscrows}</span>
              </div>
              <div className="w-full bg-gray-200 rounded-full h-2">
                <div
                  className="bg-red-600 h-2 rounded-full"
                  style={{ width: `${(analytics.disputedEscrows / analytics.totalEscrows) * 100}%` }}
                ></div>
              </div>
            </div>
          </div>

          <div className="mt-6 grid grid-cols-2 gap-4">
            <div className="text-center p-3 bg-gray-50 rounded-lg">
              <div className="text-lg font-bold text-gray-900">
                {(analytics.averageEscrowValue / 1000000).toFixed(2)}
              </div>
              <div className="text-sm text-gray-600">Avg Escrow Value (sBTC)</div>
            </div>
            <div className="text-center p-3 bg-gray-50 rounded-lg">
              <div className="text-lg font-bold text-gray-900">
                {analytics.averageResolutionTime.toFixed(1)}
              </div>
              <div className="text-sm text-gray-600">Avg Resolution Time (days)</div>
            </div>
          </div>
        </div>

        {/* Platform Health */}
        <div className="card">
          <h3 className="text-lg font-semibold mb-6 flex items-center">
            <Shield className="h-5 w-5 mr-2 text-green-600" />
            Platform Health & Security
          </h3>

          <div className="space-y-4">
            <div className="flex items-center justify-between p-3 bg-gray-50 rounded-lg">
              <div className="flex items-center space-x-3">
                <div className={`w-3 h-3 rounded-full ${analytics.platformHealth.emergencyPause ? 'bg-red-500' : 'bg-green-500'}`}></div>
                <span className="font-medium">Emergency Pause</span>
              </div>
              <span className={`text-sm font-medium ${analytics.platformHealth.emergencyPause ? 'text-red-600' : 'text-green-600'}`}>
                {analytics.platformHealth.emergencyPause ? 'ACTIVE' : 'INACTIVE'}
              </span>
            </div>

            <div className="flex items-center justify-between p-3 bg-gray-50 rounded-lg">
              <div className="flex items-center space-x-3">
                <div className={`w-3 h-3 rounded-full ${analytics.platformHealth.circuitBreaker ? 'bg-red-500' : 'bg-green-500'}`}></div>
                <span className="font-medium">Circuit Breaker</span>
              </div>
              <span className={`text-sm font-medium ${analytics.platformHealth.circuitBreaker ? 'text-red-600' : 'text-green-600'}`}>
                {analytics.platformHealth.circuitBreaker ? 'TRIPPED' : 'NORMAL'}
              </span>
            </div>

            <div className="p-3 bg-gray-50 rounded-lg">
              <div className="flex items-center justify-between mb-2">
                <span className="font-medium">Last Security Event</span>
                <span className="text-sm text-gray-600">
                  {formatTimeAgo(analytics.platformHealth.lastSecurityEvent)}
                </span>
              </div>
              <div className="text-sm text-gray-600">
                All security systems operating normally
              </div>
            </div>

            <div className="p-3 bg-green-50 border border-green-200 rounded-lg">
              <div className="flex items-start space-x-3">
                <CheckCircle className="h-5 w-5 text-green-600 mt-0.5" />
                <div>
                  <div className="font-medium text-green-800">System Status: Healthy</div>
                  <div className="text-sm text-green-700 mt-1">
                    All security measures active and functioning properly
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Recent Activity */}
        <div className="card lg:col-span-2">
          <h3 className="text-lg font-semibold mb-6 flex items-center">
            <Clock className="h-5 w-5 mr-2 text-blue-600" />
            Recent Platform Activity
          </h3>

          <div className="space-y-3">
            {[
              { type: 'escrow-created', amount: '5.0 sBTC', time: '2 hours ago', status: 'success' },
              { type: 'milestone-completed', amount: '2.0 sBTC', time: '4 hours ago', status: 'success' },
              { type: 'dispute-resolved', amount: '3.5 sBTC', time: '1 day ago', status: 'success' },
              { type: 'escrow-funded', amount: '1.2 sBTC', time: '1 day ago', status: 'success' },
              { type: 'arbitrator-staked', amount: '10.0 sBTC', time: '2 days ago', status: 'success' },
              { type: 'rate-limit-triggered', amount: 'N/A', time: '3 days ago', status: 'warning' }
            ].map((activity, index) => (
              <div key={index} className="flex items-center justify-between p-3 bg-gray-50 rounded-lg">
                <div className="flex items-center space-x-3">
                  {activity.status === 'success' ? (
                    <CheckCircle className="h-4 w-4 text-green-600" />
                  ) : (
                    <AlertTriangle className="h-4 w-4 text-yellow-600" />
                  )}
                  <div>
                    <div className="font-medium text-gray-900 capitalize">
                      {activity.type.replace('-', ' ')}
                    </div>
                    <div className="text-sm text-gray-600">
                      {activity.amount !== 'N/A' ? `${activity.amount}` : 'Security event'}
                    </div>
                  </div>
                </div>
                <div className="text-sm text-gray-500">{activity.time}</div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Fee Collection Summary */}
      <div className="mt-8">
        <div className="card">
          <h3 className="text-lg font-semibold mb-4 flex items-center">
            <DollarSign className="h-5 w-5 mr-2 text-green-600" />
            Fee Collection Summary
          </h3>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <div className="text-center p-4 bg-blue-50 rounded-lg">
              <div className="text-2xl font-bold text-blue-900">
                {(analytics.totalFeesCollected * 0.025 / 1000000).toFixed(2)}
              </div>
              <div className="text-sm text-blue-700">Treasury Fees (2.5%)</div>
            </div>

            <div className="text-center p-4 bg-purple-50 rounded-lg">
              <div className="text-2xl font-bold text-purple-900">
                {(analytics.totalFeesCollected * 0.01 / 1000000).toFixed(2)}
              </div>
              <div className="text-sm text-purple-700">Arbitration Fees (1%)</div>
            </div>

            <div className="text-center p-4 bg-green-50 rounded-lg">
              <div className="text-2xl font-bold text-green-900">
                {(analytics.totalFeesCollected / 1000000).toFixed(2)}
              </div>
              <div className="text-sm text-green-700">Total Collected</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
