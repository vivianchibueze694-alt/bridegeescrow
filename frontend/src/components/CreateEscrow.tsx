import { useState } from 'react'
import { UserSession } from '@stacks/connect'
import { Plus, Users, DollarSign, Target, AlertCircle } from 'lucide-react'

interface CreateEscrowProps {
  userSession: UserSession
}

export function CreateEscrow({ userSession }: CreateEscrowProps) {
  const [formData, setFormData] = useState({
    seller: '',
    arbitrator: '',
    amount: '',
    milestones: '1',
    description: ''
  })
  const [isCreating, setIsCreating] = useState(false)
  const [errors, setErrors] = useState<Record<string, string>>({})

  const validateForm = () => {
    const newErrors: Record<string, string> = {}

    if (!formData.seller.trim()) {
      newErrors.seller = 'Seller address is required'
    } else if (!formData.seller.startsWith('ST')) {
      newErrors.seller = 'Invalid Stacks address format'
    }

    if (!formData.arbitrator.trim()) {
      newErrors.arbitrator = 'Arbitrator address is required'
    } else if (!formData.arbitrator.startsWith('ST')) {
      newErrors.arbitrator = 'Invalid Stacks address format'
    }

    const amount = parseFloat(formData.amount)
    if (!formData.amount.trim() || isNaN(amount) || amount <= 0) {
      newErrors.amount = 'Valid amount is required'
    } else if (amount < 0.001) {
      newErrors.amount = 'Minimum amount is 0.001 sBTC'
    }

    const milestones = parseInt(formData.milestones)
    if (isNaN(milestones) || milestones < 1 || milestones > 100) {
      newErrors.milestones = 'Milestones must be between 1 and 100'
    }

    setErrors(newErrors)
    return Object.keys(newErrors).length === 0
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()

    if (!validateForm()) {
      return
    }

    setIsCreating(true)

    try {
      // Mock escrow creation - in real implementation, this would call the contract
      await new Promise(resolve => setTimeout(resolve, 2000))

      alert('Escrow created successfully!')

      // Reset form
      setFormData({
        seller: '',
        arbitrator: '',
        amount: '',
        milestones: '1',
        description: ''
      })
      setErrors({})

    } catch (error) {
      console.error('Failed to create escrow:', error)
      alert('Failed to create escrow. Please try again.')
    } finally {
      setIsCreating(false)
    }
  }

  const handleInputChange = (field: string, value: string) => {
    setFormData(prev => ({ ...prev, [field]: value }))
    // Clear error when user starts typing
    if (errors[field]) {
      setErrors(prev => ({ ...prev, [field]: '' }))
    }
  }

  return (
    <div>
      <div className="mb-8">
        <h2 className="text-3xl font-bold text-gray-900">Create New Escrow</h2>
        <p className="text-gray-600 mt-1">Set up a secure cross-chain transaction with milestone-based releases</p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
        {/* Form */}
        <div className="lg:col-span-2">
          <form onSubmit={handleSubmit} className="space-y-6">
            {/* Seller */}
            <div>
              <label className="label flex items-center space-x-2">
                <Users className="h-4 w-4" />
                <span>Seller Address</span>
              </label>
              <input
                type="text"
                value={formData.seller}
                onChange={(e) => handleInputChange('seller', e.target.value)}
                placeholder="ST..."
                className={`input mt-1 ${errors.seller ? 'border-red-500' : ''}`}
              />
              {errors.seller && (
                <p className="text-red-600 text-sm mt-1 flex items-center space-x-1">
                  <AlertCircle className="h-4 w-4" />
                  <span>{errors.seller}</span>
                </p>
              )}
            </div>

            {/* Arbitrator */}
            <div>
              <label className="label flex items-center space-x-2">
                <Users className="h-4 w-4" />
                <span>Arbitrator Address</span>
              </label>
              <input
                type="text"
                value={formData.arbitrator}
                onChange={(e) => handleInputChange('arbitrator', e.target.value)}
                placeholder="ST..."
                className={`input mt-1 ${errors.arbitrator ? 'border-red-500' : ''}`}
              />
              {errors.arbitrator && (
                <p className="text-red-600 text-sm mt-1 flex items-center space-x-1">
                  <AlertCircle className="h-4 w-4" />
                  <span>{errors.arbitrator}</span>
                </p>
              )}
            </div>

            {/* Amount and Milestones */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <div>
                <label className="label flex items-center space-x-2">
                  <DollarSign className="h-4 w-4" />
                  <span>Amount (sBTC)</span>
                </label>
                <input
                  type="number"
                  step="0.001"
                  min="0.001"
                  value={formData.amount}
                  onChange={(e) => handleInputChange('amount', e.target.value)}
                  placeholder="1.000"
                  className={`input mt-1 ${errors.amount ? 'border-red-500' : ''}`}
                />
                {errors.amount && (
                  <p className="text-red-600 text-sm mt-1 flex items-center space-x-1">
                    <AlertCircle className="h-4 w-4" />
                    <span>{errors.amount}</span>
                  </p>
                )}
              </div>

              <div>
                <label className="label flex items-center space-x-2">
                  <Target className="h-4 w-4" />
                  <span>Number of Milestones</span>
                </label>
                <select
                  value={formData.milestones}
                  onChange={(e) => handleInputChange('milestones', e.target.value)}
                  className={`input mt-1 ${errors.milestones ? 'border-red-500' : ''}`}
                >
                  {Array.from({ length: 10 }, (_, i) => i + 1).map(num => (
                    <option key={num} value={num.toString()}>{num}</option>
                  ))}
                </select>
                {errors.milestones && (
                  <p className="text-red-600 text-sm mt-1 flex items-center space-x-1">
                    <AlertCircle className="h-4 w-4" />
                    <span>{errors.milestones}</span>
                  </p>
                )}
              </div>
            </div>

            {/* Description */}
            <div>
              <label className="label">Transaction Description (Optional)</label>
              <textarea
                value={formData.description}
                onChange={(e) => handleInputChange('description', e.target.value)}
                placeholder="Describe the goods/services being exchanged..."
                rows={4}
                className="input mt-1"
                maxLength={500}
              />
              <p className="text-sm text-gray-500 mt-1">
                {formData.description.length}/500 characters
              </p>
            </div>

            {/* Submit Button */}
            <div className="pt-4">
              <button
                type="submit"
                disabled={isCreating}
                className="btn-primary w-full flex items-center justify-center space-x-2 disabled:opacity-50"
              >
                {isCreating ? (
                  <>
                    <div className="animate-spin rounded-full h-5 w-5 border-b-2 border-white"></div>
                    <span>Creating Escrow...</span>
                  </>
                ) : (
                  <>
                    <Plus className="h-5 w-5" />
                    <span>Create Escrow</span>
                  </>
                )}
              </button>
            </div>
          </form>
        </div>

        {/* Info Panel */}
        <div className="space-y-6">
          <div className="card">
            <h3 className="text-lg font-semibold mb-4">How It Works</h3>
            <div className="space-y-4">
              <div className="flex items-start space-x-3">
                <div className="bg-blue-100 rounded-full p-1">
                  <span className="text-blue-600 font-bold text-sm">1</span>
                </div>
                <div>
                  <div className="font-medium text-gray-900">Fund Escrow</div>
                  <div className="text-sm text-gray-600">Deposit sBTC into the secure escrow</div>
                </div>
              </div>

              <div className="flex items-start space-x-3">
                <div className="bg-blue-100 rounded-full p-1">
                  <span className="text-blue-600 font-bold text-sm">2</span>
                </div>
                <div>
                  <div className="font-medium text-gray-900">Milestone Delivery</div>
                  <div className="text-sm text-gray-600">Seller completes work in milestones</div>
                </div>
              </div>

              <div className="flex items-start space-x-3">
                <div className="bg-blue-100 rounded-full p-1">
                  <span className="text-blue-600 font-bold text-sm">3</span>
                </div>
                <div>
                  <div className="font-medium text-gray-900">Release Funds</div>
                  <div className="text-sm text-gray-600">Buyer releases funds for completed work</div>
                </div>
              </div>

              <div className="flex items-start space-x-3">
                <div className="bg-blue-100 rounded-full p-1">
                  <span className="text-blue-600 font-bold text-sm">4</span>
                </div>
                <div>
                  <div className="font-medium text-gray-900">Arbitration</div>
                  <div className="text-sm text-gray-600">Disputes resolved by trusted arbitrators</div>
                </div>
              </div>
            </div>
          </div>

          <div className="card">
            <h3 className="text-lg font-semibold mb-4">Security Features</h3>
            <ul className="space-y-2 text-sm text-gray-600">
              <li className="flex items-center space-x-2">
                <CheckCircle className="h-4 w-4 text-green-600" />
                <span>Trust-minimized escrow</span>
              </li>
              <li className="flex items-center space-x-2">
                <CheckCircle className="h-4 w-4 text-green-600" />
                <span>Milestone-based releases</span>
              </li>
              <li className="flex items-center space-x-2">
                <CheckCircle className="h-4 w-4 text-green-600" />
                <span>Arbitrator dispute resolution</span>
              </li>
              <li className="flex items-center space-x-2">
                <CheckCircle className="h-4 w-4 text-green-600" />
                <span>Time-locked operations</span>
              </li>
              <li className="flex items-center space-x-2">
                <CheckCircle className="h-4 w-4 text-green-600" />
                <span>Emergency pause functionality</span>
              </li>
            </ul>
          </div>

          <div className="card bg-yellow-50 border-yellow-200">
            <div className="flex items-start space-x-3">
              <AlertTriangle className="h-5 w-5 text-yellow-600 mt-0.5" />
              <div>
                <h4 className="font-medium text-yellow-800">Important Notes</h4>
                <ul className="text-sm text-yellow-700 mt-2 space-y-1">
                  <li>• Ensure arbitrator has sufficient stake</li>
                  <li>• Funds are locked until milestones complete</li>
                  <li>• Dispute window: 1 week after timeout</li>
                  <li>• Arbitration fee: 1% of escrow amount</li>
                  <li>• Treasury fee: 2.5% of escrow amount</li>
                </ul>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
