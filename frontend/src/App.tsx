
import {
  Shield,
  LayoutDashboard,
  Globe,
  Smartphone,
  Activity,
  Wifi,
  LockKeyhole,
  Bell,
  Search,
  ChevronRight,
  ShieldCheck,
  ShieldAlert,
  Zap,
  ArrowUpRight,
  Menu,
  Bot,
  Send,
  Sparkles,
} from 'lucide-react'

import api from './api/api'

import { useEffect, useState } from 'react'

const modules = [
  {
    title: 'Phishing URL Detection',
    description: 'Analyse suspicious links using machine learning.',
    icon: Globe,
    status: 'Active',
    color: 'cyan',
  },
  {
    title: 'App Permission Risk',
    description: 'Identify potentially dangerous app permissions.',
    icon: Smartphone,
    status: 'Active',
    color: 'purple',
  },
  {
    title: 'Security Anomaly Detection',
    description: 'Detect unusual smartphone activity patterns.',
    icon: Activity,
    status: 'Active',
    color: 'blue',
  },
  {
    title: 'Wi-Fi Security Assessment',
    description: 'Evaluate network security and connection risks.',
    icon: Wifi,
    status: 'Coming soon',
    color: 'orange',
  },
]

const activities = [
  {
    title: 'System initialised',
    detail: 'PHONEGUARD AI security services are online.',
    time: 'Just now',
    type: 'success',
  },
  {
    title: 'ML detection engines ready',
    detail: 'Three machine learning modules are available.',
    time: 'Recently',
    type: 'success',
  },
  {
    title: 'Threat monitoring',
    detail: 'Waiting for activity analysis.',
    time: 'Monitoring',
    type: 'info',
  },
]

function App() {
  const [backendStatus, setBackendStatus] = useState('Checking...')

  const [phishingUrl, setPhishingUrl] = useState('')
  const [phishingResult, setPhishingResult] = useState<any>(null)
  const [phishingError, setPhishingError] = useState('')
  const [scanning, setScanning] = useState(false)
  const [appName, setAppName] = useState('')
  const [permissions, setPermissions] = useState({
    camera: 0,
    microphone: 0,
    location: 0,
    contacts: 0,
    sms: 0,
    storage: 0,
    internet: 0,
  })
  const [permissionResult, setPermissionResult] = useState<any>(null)
  const [permissionError, setPermissionError] = useState('')
  const [permissionScanning, setPermissionScanning] = useState(false)
  const [activity, setActivity] = useState({
    login_hour: 12,
    failed_logins: 0,
    data_transfer_mb: 100,
    network_requests: 5,
    new_device: 0,
    unusual_location: 0,
  })

  const [anomalyResult, setAnomalyResult] = useState<any>(null)
  const [anomalyError, setAnomalyError] = useState('')
  const [anomalyScanning, setAnomalyScanning] = useState(false)

const [password, setPassword] = useState('')
const [showPassword, setShowPassword] = useState(false)

const [passwordResult, setPasswordResult] = useState<{
  score: number
  strength: string
  suggestions: string[]
} | null>(null)


const [breachEmail, setBreachEmail] = useState('')
const [breachResult, setBreachResult] = useState<any>(null)
const [breachError, setBreachError] = useState('')
const [breachScanning, setBreachScanning] = useState(false)

const [wifiEncryption, setWifiEncryption] = useState('WPA3')
const [wifiPasswordProtected, setWifiPasswordProtected] = useState(true)
const [wifiWpsEnabled, setWifiWpsEnabled] = useState(false)
const [wifiDefaultCredentials, setWifiDefaultCredentials] = useState(false)
const [wifiFirmwareOutdated, setWifiFirmwareOutdated] = useState(false)

const [wifiResult, setWifiResult] = useState<any>(null)
const [wifiError, setWifiError] = useState('')
const [wifiScanning, setWifiScanning] = useState(false)

const [riskResult, setRiskResult] = useState<any>(null)
const [riskError, setRiskError] = useState('')
const [riskScanning, setRiskScanning] = useState(false)

const [threatAlerts, setThreatAlerts] = useState<any>(null)
const [threatError, setThreatError] = useState('')
const [threatScanning, setThreatScanning] = useState(false)

const [simulationScenarios, setSimulationScenarios] = useState<any[]>([])
const [selectedScenario, setSelectedScenario] = useState<any>(null)
const [selectedAnswer, setSelectedAnswer] = useState('')
const [simulationResult, setSimulationResult] = useState<any>(null)
const [simulationError, setSimulationError] = useState('')
const [simulationLoading, setSimulationLoading] = useState(false)

// AI Assistant States
const [aiMessage, setAiMessage] = useState('')

const [aiMessages, setAiMessages] = useState<any[]>([
  {
    role: 'assistant',
    content:
      'Hello! I am PHONEGUARD AI. I can help you understand security threats, explain scan results, and provide cybersecurity recommendations. How can I help you today?',
  },
])

const [aiLoading, setAiLoading] = useState(false)

const [aiError, setAiError] = useState('')

const checkDataBreach = async () => {
  if (!breachEmail.trim()) {
    setBreachError('Please enter an email address.')
    setBreachResult(null)
    return
  }

  const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

  if (!emailPattern.test(breachEmail.trim())) {
    setBreachError('Please enter a valid email address.')
    setBreachResult(null)
    return
  }

  setBreachScanning(true)
  setBreachError('')
  setBreachResult(null)

  try {
    const response = await api.post('data-breach-check/', {
      email: breachEmail.trim(),
    })

    setBreachResult(response.data)
  } catch (error: any) {
    setBreachError(
      error.response?.data?.error ||
      'Unable to check this email address.'
    )
  } finally {
    setBreachScanning(false)
  }
}

const assessWifi = async () => {
  setWifiScanning(true)
  setWifiError('')
  setWifiResult(null)

  try {
    const response = await api.post('wifi-security-assessment/', {
      encryption: wifiEncryption,
      password_protected: wifiPasswordProtected,
      wps_enabled: wifiWpsEnabled,
      default_credentials: wifiDefaultCredentials,
      firmware_outdated: wifiFirmwareOutdated,
    })

    setWifiResult(response.data)
  } catch (error: any) {
    setWifiError(
      error.response?.data?.error ||
      'Unable to assess Wi-Fi security.'
    )
  } finally {
    setWifiScanning(false)
  }
}

const assessOverallRisk = async () => {
  setRiskScanning(true)
  setRiskError('')
  setRiskResult(null)

  try {
    const response = await api.post('security-risk-assessment/', {
      phishing: phishingResult,
      permissions: permissionResult,
      anomaly: anomalyResult,
      password: passwordResult,
      breach: breachResult,
      wifi: wifiResult,
    })

    setRiskResult(response.data)
  } catch (error: any) {
    setRiskError(
      error.response?.data?.error ||
      'Unable to calculate the overall security risk.'
    )
  } finally {
    setRiskScanning(false)
  }
}


const generateThreatAlerts = async () => {
  setThreatScanning(true)
  setThreatError('')
  setThreatAlerts(null)

  try {
    const response = await api.post('threat-monitoring/', {
      phishing: phishingResult,
      permissions: permissionResult,
      anomaly: anomalyResult,
      password: passwordResult,
      breach: breachResult,
      wifi: wifiResult,
    })

    setThreatAlerts(response.data)
  } catch (error: any) {
    setThreatError(
      error.response?.data?.error ||
      'Unable to generate security alerts.'
    )
  } finally {
    setThreatScanning(false)
  }
}


const loadSimulationScenarios = async () => {
  setSimulationLoading(true)
  setSimulationError('')
  setSimulationResult(null)
  setSelectedScenario(null)
  setSelectedAnswer('')

  try {
    const response = await api.get('simulation-scenarios/')
    setSimulationScenarios(response.data.scenarios)
  } catch (error: any) {
    setSimulationError(
      error.response?.data?.error ||
      'Unable to load simulation scenarios. Please try again.'
    )
  } finally {
    setSimulationLoading(false)
  }
}

const submitSimulationAnswer = async () => {
  if (!selectedScenario || !selectedAnswer) {
    setSimulationError('Please select an answer first.')
    return
  }

  setSimulationLoading(true)
  setSimulationError('')

  try {
    const response = await api.post('submit-simulation-answer/', {
      scenario_id: selectedScenario.id,
      selected_answer: selectedAnswer
    })

    setSimulationResult(response.data)
  } catch (error: any) {
    setSimulationError(
      error.response?.data?.error ||
      'Unable to submit your answer. Please try again.'
    )
  } finally {
    setSimulationLoading(false)
  }
}


const checkPasswordStrength = () => {
  const checks = [
    password.length >= 8,
    password.length >= 12,
    /[A-Z]/.test(password),
    /[a-z]/.test(password),
    /[0-9]/.test(password),
    /[^A-Za-z0-9]/.test(password),
  ]

  const score = checks.filter(Boolean).length

  let strength = 'Weak'

  if (score >= 5) {
    strength = 'Strong'
  } else if (score >= 3) {
    strength = 'Moderate'
  }

  const suggestions: string[] = []

  if (password.length < 12) {
    suggestions.push('Use at least 12 characters.')
  }

  if (!/[A-Z]/.test(password)) {
    suggestions.push('Include an uppercase letter.')
  }

  if (!/[a-z]/.test(password)) {
    suggestions.push('Include a lowercase letter.')
  }

  if (!/[0-9]/.test(password)) {
    suggestions.push('Include a number.')
  }

  if (!/[^A-Za-z0-9]/.test(password)) {
    suggestions.push('Include a special character.')
  }

  setPasswordResult({
    score,
    strength,
    suggestions,
  })
}


  const scanPhishingUrl = async () => {
  if (!phishingUrl.trim()) {
    setPhishingError('Please enter a URL.')
    setPhishingResult(null)
    return
  }

  setScanning(true)
  setPhishingError('')
  setPhishingResult(null)

  try {
  const response = await api.post('phishing-detection/', {
      url: phishingUrl,
    })

    setPhishingResult(response.data)
  } catch (error: any) {
    setPhishingError(
      error.response?.data?.error || 'Unable to analyse this URL.'
    )
  } finally {
    setScanning(false)
  }
}
  const analyseAppPermissions = async () => {
    if (!appName.trim()) {
      setPermissionError('Please enter an application name.')
      setPermissionResult(null)
      return
    }

    setPermissionScanning(true)
    setPermissionError('')
    setPermissionResult(null)

    try {
  const response = await api.post('permission-risk/', {
      app_name: appName,
      permissions: permissions,
    })

      setPermissionResult(response.data)
    } catch (error: any) {
      setPermissionError(
        error.response?.data?.error || 'Unable to analyse permissions.'
      )
    } finally {
      setPermissionScanning(false)
    }
  }

  const analyseActivity = async () => {
    setAnomalyScanning(true)
    setAnomalyError('')
    setAnomalyResult(null)

    try {
  const response = await api.post('anomaly-detection/', {
      activity: activity,
    })

      setAnomalyResult(response.data)
    } catch (error: any) {
      setAnomalyError(
        error.response?.data?.error || 'Unable to analyse activity.'
      )
    } finally {
      setAnomalyScanning(false)
    }
  }

  useEffect(() => {
    api.get('health/')
      .then(() => {
        setBackendStatus('Online')
      })
      .catch(() => {
        setBackendStatus('Offline')
      })
  }, [])

  // ==========================================
  // PHONEGUARD AI - MESSAGE SENDING FUNCTION
  // ==========================================

const sendAiMessage = async () => {
  const message = aiMessage.trim()

  if (!message || aiLoading) return

  setAiMessages((previous) => [
    ...previous,
    {
      role: 'user',
      content: message,
    },
  ])

  setAiMessage('')
  setAiLoading(true)
  setAiError('')

  try {
    const response = await api.post('ai-assistant/', {
      message,
      scan_context: {
        phishing: phishingResult,
        permissions: permissionResult,
        anomaly: anomalyResult,
        password: passwordResult,
        breach: breachResult,
        wifi: wifiResult,
        overall_risk: riskResult,
        threat_alerts: threatAlerts,
      },
    })

    setAiMessages((previous) => [
      ...previous,
      {
        role: 'assistant',
        content: response.data.response,
      },
    ])
  } catch (error: any) {
    setAiError(
      error.response?.data?.error ||
        'Unable to contact PHONEGUARD AI. Please check that Ollama is running.',
    )
  } finally {
    setAiLoading(false)
  }
}
  return (
    <div className="min-h-screen bg-[#080b14] text-slate-100">
      <div className="flex min-h-screen">
        <aside className="hidden w-64 shrink-0 border-r border-white/10 bg-[#0c1120] p-5 lg:flex lg:flex-col">
          <div className="mb-10 flex items-center gap-3">
            <div className="rounded-xl bg-cyan-400/10 p-3 text-cyan-300">
              <Shield size={27} />
            </div>
            <div>
              <h1 className="text-lg font-bold tracking-wide">
                PHONEGUARD <span className="text-cyan-400">AI</span>
              </h1>
              <p className="text-xs text-slate-500">SMARTPHONE SECURITY</p>
            </div>
          </div>

          <p className="mb-3 px-3 text-xs font-semibold uppercase tracking-widest text-slate-500">
            Main Menu
          </p>

          <nav className="space-y-2">
            <a href="#dashboard" className="flex items-center gap-3 rounded-xl border border-cyan-400/20 bg-cyan-400/10 px-4 py-3 text-cyan-300">
              <LayoutDashboard size={19} />
              <span className="text-sm font-medium">Dashboard</span>
            </a>
            <a href="#modules" className="flex items-center gap-3 rounded-xl px-4 py-3 text-slate-400 transition hover:bg-white/5 hover:text-white">
              <ShieldCheck size={19} />
              <span className="text-sm">Security Modules</span>
            </a>
            <a href="#activity" className="flex items-center gap-3 rounded-xl px-4 py-3 text-slate-400 transition hover:bg-white/5 hover:text-white">
              <Activity size={19} />
              <span className="text-sm">Threat Monitoring</span>
            </a>
            <a href="#network" className="flex items-center gap-3 rounded-xl px-4 py-3 text-slate-400 transition hover:bg-white/5 hover:text-white">
              <Wifi size={19} />
              <span className="text-sm">Network Security</span>
            </a>
            <a href="#ai-assistant" className="flex items-center gap-3 rounded-xl px-4 py-3 text-slate-400 transition hover:bg-violet-400/10 hover:text-violet-300">
              <Bot size={19} />
              <span className="text-sm">AI Security Assistant</span>
              <Sparkles size={14} className="ml-auto text-violet-400" />
            </a>
          </nav>

          <div className="mt-auto rounded-2xl border border-cyan-400/20 bg-gradient-to-br from-cyan-400/10 to-purple-500/10 p-4">
            <ShieldCheck className="mb-3 text-cyan-300" size={25} />
            <p className="text-sm font-semibold">AI Protection</p>
            <p className="mt-1 text-xs leading-5 text-slate-400">
              Your security dashboard is ready for analysis.
            </p>
            <div className="mt-4 flex items-center gap-2 text-xs text-emerald-400">
              <span className="h-2 w-2 rounded-full bg-emerald-400" />
              System online
            </div>
          </div>
        </aside>

        <main className="min-w-0 flex-1">
          <header className="flex h-20 items-center justify-between border-b border-white/10 px-5 md:px-8">
            <div className="flex items-center gap-3">
              <button className="rounded-lg border border-white/10 p-2 text-slate-400 lg:hidden" aria-label="Open menu">
                <Menu size={21} />
              </button>
              <div>
                <p className="text-xs text-slate-500">PHONEGUARD AI / OVERVIEW</p>
                <h2 className="mt-1 text-lg font-semibold">Security Dashboard</h2>
              </div>
            </div>

            <div className="flex items-center gap-3">
              <button className="hidden rounded-xl border border-white/10 p-2.5 text-slate-400 sm:block" aria-label="Search">
                <Search size={19} />
              </button>
              <button className="relative rounded-xl border border-white/10 p-2.5 text-slate-400" aria-label="Notifications">
                <Bell size={19} />
                <span className="absolute right-2 top-2 h-2 w-2 rounded-full bg-cyan-400" />
              </button>
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-400 to-purple-500 font-bold text-slate-950">
                PG
              </div>
            </div>
          </header>

          {/* Phishing URL Scanner */}
          <section className="mx-5 mt-8 rounded-2xl border border-cyan-400/20 bg-[#0c1424] p-6 md:mx-8">
            <div className="mb-5 flex items-center gap-3">
              <div className="rounded-xl bg-cyan-400/10 p-3 text-cyan-300">
                <ShieldCheck size={25} />
              </div>
              <div>
                <h3 className="text-lg font-semibold">Phishing URL Detection</h3>
                <p className="text-sm text-slate-400">
                  Analyse a website using our Machine Learning model.
                </p>
              </div>
            </div>

            <div className="flex flex-col gap-3 sm:flex-row">
              <input
                type="text"
                value={phishingUrl}
                onChange={(e) => setPhishingUrl(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') scanPhishingUrl()
                }}
                placeholder="Enter website URL (e.g. https://example.com)"
                className="min-w-0 flex-1 rounded-xl border border-white/10 bg-[#080b14] px-4 py-3 text-sm text-white outline-none focus:border-cyan-400"
              />

              <button
                onClick={scanPhishingUrl}
                disabled={scanning}
                className="rounded-xl bg-cyan-400 px-6 py-3 font-semibold text-slate-950 transition hover:bg-cyan-300 disabled:opacity-50"
              >
                {scanning ? 'Scanning...' : 'Scan URL'}
              </button>
            </div>

            {phishingError && (
              <p className="mt-4 text-sm text-red-400">{phishingError}</p>
            )}

            {phishingResult && (
              <div className="mt-5 rounded-xl border border-white/10 bg-[#080b14] p-5">
                <div className="flex items-center gap-2">
                  {phishingResult.status === 'PHISHING'
                    ? <ShieldAlert className="text-red-400" size={24} />
                    : <ShieldCheck className="text-emerald-400" size={24} />
                  }
                  <h4 className={`font-bold ${
                    phishingResult.status === 'PHISHING'
                      ? 'text-red-400'
                      : 'text-emerald-400'
                  }`}>
                    {phishingResult.status}
                  </h4>
                </div>

                <p className="mt-3 break-all text-sm text-slate-400">
                  URL: {phishingResult.url}
                </p>

                <p className="mt-2 text-sm text-slate-300">
                  Estimated phishing probability: {phishingResult.phishing_probability}%
                </p>

                <p className="mt-3 text-xs text-slate-500">
                  Machine-learning estimate only. Verify suspicious websites independently.
                </p>
              </div>
            )}
          </section>


          {/* App Permission Risk Scanner */}
          <section className="mx-5 mt-6 rounded-2xl border border-purple-400/20 bg-[#0c1424] p-6 md:mx-8">
            <div className="mb-5 flex items-center gap-3">
              <div className="rounded-xl bg-purple-400/10 p-3 text-purple-300">
                <Smartphone size={25} />
              </div>
              <div>
                <h3 className="text-lg font-semibold">App Permission Risk Analysis</h3>
                <p className="text-sm text-slate-400">
                  Review application permissions using Machine Learning.
                </p>
              </div>
            </div>

            <input
              type="text"
              value={appName}
              onChange={(e) => setAppName(e.target.value)}
              placeholder="Enter application name"
              className="mb-5 w-full rounded-xl border border-white/10 bg-[#080b14] px-4 py-3 text-sm text-white outline-none focus:border-purple-400"
            />

            <p className="mb-3 text-sm font-semibold text-slate-300">
              Select the permissions granted to this application:
            </p>

            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {Object.entries(permissions).map(([permission, value]) => (
                <label
                  key={permission}
                  className="flex cursor-pointer items-center gap-3 rounded-xl border border-white/10 bg-[#080b14] p-3 text-sm capitalize text-slate-300"
                >
                  <input
                    type="checkbox"
                    checked={value === 1}
                    onChange={(e) => {
                      setPermissions((previous) => ({
                        ...previous,
                        [permission]: e.target.checked ? 1 : 0,
                      }))
                    }}
                    className="h-4 w-4 accent-purple-400"
                  />
                  {permission}

                </label>
              ))}
            </div>

            <button
              onClick={analyseAppPermissions}
              disabled={permissionScanning}
              className="mt-5 rounded-xl bg-purple-400 px-6 py-3 font-semibold text-slate-950 transition hover:bg-purple-300 disabled:opacity-50"
            >
              {permissionScanning ? 'Analysing...' : 'Analyse Permissions'}
            </button>

            {permissionError && (
              <p className="mt-4 text-sm text-red-400">{permissionError}</p>
            )}

            {permissionResult && (
              <div className="mt-5 rounded-xl border border-white/10 bg-[#080b14] p-5">
                <h4 className="text-lg font-bold text-purple-300">
                  {permissionResult.application_name}
                </h4>

                <p className="mt-3 text-sm text-slate-300">
                  Predicted Risk: {permissionResult.predicted_risk}
                </p>

                <h5 className="mt-5 font-semibold text-slate-200">
                  Granted Permissions
                </h5>
                <ul className="mt-2 space-y-2 text-sm text-slate-400">
                  {permissionResult.granted_permissions.map((item: any) => (
                    <li key={item.permission}>
                      <span className="capitalize text-slate-200">
                        {item.permission}
                      </span>: {item.description}
                    </li>
                  ))}
                </ul>

                <h5 className="mt-5 font-semibold text-slate-200">
                  Security Observations
                </h5>
                <ul className="mt-2 list-disc space-y-2 pl-5 text-sm text-slate-400">
                  {permissionResult.security_observations.map((item: string, index: number) => (
                    <li key={index}>{item}</li>
                  ))}
                </ul>

                <h5 className="mt-5 font-semibold text-slate-200">
                  Recommendations
                </h5>
                <ul className="mt-2 list-disc space-y-2 pl-5 text-sm text-slate-400">
                  {permissionResult.recommendations.map((item: string, index: number) => (
                    <li key={index}>{item}</li>
                  ))}
                </ul>

                <p className="mt-5 text-xs text-yellow-400">
                  {permissionResult.model_note}
                </p>
              </div>
            )}
          </section>


          {/* Security Anomaly Detection Scanner */}
          <section className="mx-5 mt-6 rounded-2xl border border-blue-400/20 bg-[#0c1424] p-6 md:mx-8">
            <div className="mb-5 flex items-center gap-3">
              <div className="rounded-xl bg-blue-400/10 p-3 text-blue-300">
                <Activity size={25} />
              </div>
              <div>
                <h3 className="text-lg font-semibold">Security Anomaly Detection</h3>
                <p className="text-sm text-slate-400">
                  Analyse smartphone activity using Machine Learning.
                </p>
              </div>
            </div>


<div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
  <label className="text-sm text-slate-300">
    Login Hour (0–23)
    <input
      type="number"
      min="0"
      max="23"
      value={activity.login_hour}
      onChange={(e) => setActivity({...activity, login_hour: Number(e.target.value)})}
      className="mt-2 w-full rounded-xl border border-white/10 bg-[#080b14] px-4 py-3 text-white"
    />
  </label>

  <label className="text-sm text-slate-300">
    Failed Logins
    <input
      type="number"
      min="0"
      value={activity.failed_logins}
      onChange={(e) => setActivity({...activity, failed_logins: Number(e.target.value)})}
      className="mt-2 w-full rounded-xl border border-white/10 bg-[#080b14] px-4 py-3 text-white"
    />
  </label>

  <label className="text-sm text-slate-300">
    Network Requests
    <input
      type="number"
      min="0"
      value={activity.network_requests}
      onChange={(e) => setActivity({...activity, network_requests: Number(e.target.value)})}
      className="mt-2 w-full rounded-xl border border-white/10 bg-[#080b14] px-4 py-3 text-white"
    />
  </label>

  <label className="text-sm text-slate-300">
    Data Transfer (MB)
    <input
      type="number"
      min="0"
      value={activity.data_transfer_mb}
      onChange={(e) => setActivity({...activity, data_transfer_mb: Number(e.target.value)})}
      className="mt-2 w-full rounded-xl border border-white/10 bg-[#080b14] px-4 py-3 text-white"
    />
  </label>

  <label className="flex items-center gap-3 rounded-xl border border-white/10 bg-[#080b14] p-4 text-sm text-slate-300">
    <input
      type="checkbox"
      checked={activity.new_device === 1}
      onChange={(e) => setActivity({...activity, new_device: e.target.checked ? 1 : 0})}
      className="h-4 w-4 accent-blue-400"
    />
    Login from a new device
  </label>

  <label className="flex items-center gap-3 rounded-xl border border-white/10 bg-[#080b14] p-4 text-sm text-slate-300">
    <input
      type="checkbox"
      checked={activity.unusual_location === 1}
      onChange={(e) => setActivity({...activity, unusual_location: e.target.checked ? 1 : 0})}
      className="h-4 w-4 accent-blue-400"
    />
    Login from an unusual location
  </label>
</div>

            <button
              onClick={analyseActivity}
              disabled={anomalyScanning}
              className="mt-5 rounded-xl bg-blue-400 px-6 py-3 font-semibold text-slate-950 hover:bg-blue-300 disabled:opacity-50"
            >
              {anomalyScanning ? 'Analysing Activity...' : 'Analyse Activity'}
            </button>

            {anomalyError && (
              <p className="mt-4 text-sm text-red-400">{anomalyError}</p>
            )}

            {anomalyResult && (
              <div className="mt-5 rounded-xl border border-white/10 bg-[#080b14] p-5">
                <h4 className="text-lg font-bold text-blue-300">
                  {anomalyResult.status}
                </h4>
                <p className="mt-3 text-sm text-slate-300">
                  Risk Level: {anomalyResult.risk_level}
                </p>
                <p className="mt-2 text-sm text-slate-300">
                  Anomaly Score: {anomalyResult.anomaly_score}
                </p>
                <p className="mt-3 text-sm text-slate-400">
                  {anomalyResult.message}
                </p>
                <p className="mt-4 text-xs text-yellow-400">
                  {anomalyResult.model_note}
                </p>
              </div>
            )}
          </section>


{/* Overall Security Risk Assessment */}
<section className="mx-5 mt-6 rounded-2xl border border-cyan-400/20 bg-[#0c1424] p-6 md:mx-8">
  <div className="mb-5 flex items-center gap-3">
    <div className="rounded-xl bg-cyan-400/10 p-3 text-cyan-300">
      <ShieldCheck size={25} />
    </div>
    <div>
      <h3 className="text-lg font-semibold">
        Overall Security Risk Assessment
      </h3>
      <p className="text-sm text-slate-400">
        Combine the results of six security modules into one risk assessment.
      </p>
    </div>
  </div>

  <button
    type="button"
    onClick={assessOverallRisk}
    disabled={riskScanning}
    className="rounded-xl bg-cyan-400 px-6 py-3 font-semibold text-slate-950 hover:bg-cyan-300 disabled:opacity-50"
  >
    {riskScanning ? 'Calculating Risk...' : 'Calculate Overall Security Risk'}
  </button>

  {riskError && (
    <p className="mt-4 text-sm text-red-400">{riskError}</p>
  )}

  {riskResult && (
    <div className="mt-6 rounded-xl border border-white/10 bg-[#080b14] p-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h4 className="text-lg font-bold text-cyan-300">
            Security Risk Score
          </h4>
          <p className="mt-1 text-sm text-slate-400">
            Combined assessment result
          </p>
        </div>

        <div className="text-right">
          <p className="text-4xl font-bold text-white">
            {riskResult.overall_risk_score}/100
          </p>
          <p className={`mt-1 font-semibold ${
            riskResult.risk_level === 'Low'
              ? 'text-green-400'
              : riskResult.risk_level === 'Moderate'
              ? 'text-yellow-400'
              : riskResult.risk_level === 'High'
              ? 'text-orange-400'
              : 'text-red-400'
          }`}>
            {riskResult.risk_level} Risk
          </p>
        </div>
      </div>

      <div className="mt-5 h-3 overflow-hidden rounded-full bg-slate-800">
        <div
          className="h-full rounded-full bg-cyan-400 transition-all duration-700"
          style={{
            width: `${riskResult.overall_risk_score}%`
          }}
        />
      </div>

      <h5 className="mt-6 font-semibold text-slate-200">
        Module-wise Risk Contributions
      </h5>

      <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {Object.entries(riskResult.module_scores || {}).map(
          ([module, score]) => (
            <div
              key={module}
              className="rounded-xl border border-white/10 bg-[#0c1424] p-4"
            >
              <p className="text-sm capitalize text-slate-400">
                {module.replace('_', ' ')}
              </p>
              <p className="mt-2 text-xl font-bold text-cyan-300">
                {score as number} points
              </p>
            </div>
          )
        )}
      </div>

      <h5 className="mt-6 font-semibold text-slate-200">
        Security Observations
      </h5>

      {riskResult.observations?.length > 0 ? (
        <ul className="mt-3 space-y-2">
          {riskResult.observations.map(
            (item: string, index: number) => (
              <li key={index} className="text-sm text-slate-400">
                • {item}
              </li>
            )
          )}
        </ul>
      ) : (
        <p className="mt-2 text-sm text-green-400">
          No issues were reported by the supplied module results.
        </p>
      )}

      <h5 className="mt-6 font-semibold text-slate-200">
        Recommendations
      </h5>

      {riskResult.recommendations?.length > 0 ? (
        <ul className="mt-3 space-y-2">
          {riskResult.recommendations.map(
            (item: string, index: number) => (
              <li key={index} className="text-sm text-slate-400">
                • {item}
              </li>
            )
          )}
        </ul>
      ) : (
        <p className="mt-2 text-sm text-slate-400">
          Continue following good security practices.
        </p>
      )}

      <p className="mt-5 text-xs text-slate-500">
        {riskResult.note}
      </p>
    </div>
  )}

  <p className="mt-4 text-xs text-slate-500">
    This assessment combines available module results. Run the individual
    scanners first for a more meaningful combined score. It does not directly
    scan or verify the physical smartphone.
  </p>
</section>


{/* Threat Monitoring and Alerts */}
<section className="mx-5 mt-6 rounded-2xl border border-red-400/20 bg-[#0c1424] p-6 md:mx-8">

  <div className="mb-5 flex items-center gap-3">
    <div className="rounded-xl bg-red-400/10 p-3 text-red-300">
      <ShieldAlert size={25} />
    </div>

    <div>
      <h3 className="text-lg font-semibold">
        Threat Monitoring & Alerts
      </h3>
      <p className="text-sm text-slate-400">
        Monitor submitted scanner results and generate security alerts.
      </p>
    </div>
  </div>

  <button
    type="button"
    onClick={generateThreatAlerts}
    disabled={threatScanning}
    className="rounded-xl bg-red-400 px-6 py-3 font-semibold text-slate-950 hover:bg-red-300 disabled:opacity-50"
  >
    {threatScanning ? 'Generating Alerts...' : 'Generate Security Alerts'}
  </button>

  {threatError && (
    <p className="mt-4 text-sm text-red-400">
      {threatError}
    </p>
  )}

  {threatAlerts && (
    <div className="mt-6 rounded-xl border border-white/10 bg-[#080b14] p-5">

      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h4 className="text-lg font-bold text-red-300">
            Security Alert Summary
          </h4>
          <p className="mt-1 text-sm text-slate-400">
            Generated security notifications
          </p>
        </div>

        <div className="text-right">
          <p className="text-4xl font-bold text-white">
            {threatAlerts.alert_count}
          </p>
          <p className="text-sm text-slate-400">
            Total Alerts
          </p>
        </div>
      </div>

      <div className="mt-5 rounded-xl border border-white/10 bg-[#0c1424] p-4">
        <p className="text-sm text-slate-400">
          Monitoring Status
        </p>
        <p className={`mt-1 font-semibold ${
          threatAlerts.alert_count > 0
            ? 'text-red-400'
            : 'text-green-400'
        }`}>
          {threatAlerts.monitoring_status}
        </p>
      </div>

      <h5 className="mt-6 font-semibold text-slate-200">
        Detected Security Threats
      </h5>

      {threatAlerts.alerts?.length > 0 ? (
        <div className="mt-4 space-y-4">
          {threatAlerts.alerts.map((alert: any) => (
            <div
              key={alert.alert_id}
              className="rounded-xl border border-white/10 bg-[#0c1424] p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h6 className="font-semibold text-white">
                  {alert.title}
                </h6>

                <span className={`rounded-full px-3 py-1 text-xs font-bold ${
                  alert.severity === 'Critical'
                    ? 'bg-red-500/15 text-red-400'
                    : alert.severity === 'High'
                    ? 'bg-orange-500/15 text-orange-400'
                    : 'bg-yellow-500/15 text-yellow-400'
                }`}>
                  {alert.severity}
                </span>
              </div>

              <p className="mt-2 text-xs text-cyan-300">
                {alert.module}
              </p>

              <p className="mt-3 text-sm text-slate-400">
                {alert.description}
              </p>

              <div className="mt-4 rounded-lg bg-white/5 p-3">
                <p className="text-xs font-semibold text-cyan-300">
                  Recommended Action
                </p>
                <p className="mt-1 text-sm text-slate-300">
                  {alert.recommendation}
                </p>
              </div>

              <p className="mt-3 text-xs text-slate-500">
                {new Date(alert.timestamp).toLocaleString()}
              </p>
            </div>
          ))}
        </div>
      ) : (
        <p className="mt-3 text-sm text-green-400">
          No security alerts generated from the submitted scan results.
        </p>
      )}

      <p className="mt-5 text-xs text-slate-500">
        {threatAlerts.note}
      </p>
    </div>
  )}
</section>


{/* Cybersecurity Simulation Lab */}
<section className="mx-5 mt-6 rounded-2xl border border-cyan-400/20 bg-[#0c1424] p-6 md:mx-8">

  <div className="mb-6 flex flex-wrap items-center gap-3">
    <div className="rounded-xl bg-cyan-400/10 p-3 text-cyan-300">
      <Shield size={25} />
    </div>

    <div>
      <h3 className="text-lg font-semibold text-white">
        Cybersecurity Simulation Lab
      </h3>
      <p className="text-sm text-slate-400">
        Test your cybersecurity knowledge through interactive threat scenarios.
      </p>
    </div>
  </div>

  <div className="mb-6 rounded-xl border border-cyan-400/20 bg-cyan-400/5 p-4">
    <p className="text-sm text-cyan-300 font-semibold">
      SECURITY TRAINING MODULE
    </p>
    <p className="mt-2 text-sm text-slate-300">
      Explore simulated cybersecurity situations, identify potential threats,
      and learn how to respond safely.
    </p>
    <p className="mt-2 text-xs text-slate-500">
      Educational simulations only. No real cyberattacks are performed.
    </p>
  </div>

  <button
    type="button"
    onClick={loadSimulationScenarios}
    disabled={simulationLoading}
    className="rounded-xl bg-cyan-400 px-6 py-3 font-semibold text-slate-950 hover:bg-cyan-300 disabled:opacity-50"
  >
    {simulationLoading ? 'Loading Scenarios...' : 'Explore Simulations'}
  </button>

  {simulationError && (
    <p className="mt-4 text-sm text-red-400">
      {simulationError}
    </p>
  )}

  {simulationScenarios.length > 0 && (
    <div className="mt-6 grid gap-4 md:grid-cols-2">

      {simulationScenarios.map((scenario: any) => (
        <button
          key={scenario.id}
          type="button"
          onClick={() => {
            setSelectedScenario(scenario)
            setSelectedAnswer('')
            setSimulationResult(null)
            setSimulationError('')
          }}
          className={`rounded-xl border p-5 text-left transition ${
            selectedScenario?.id === scenario.id
              ? 'border-cyan-400 bg-cyan-400/10'
              : 'border-white/10 bg-[#080b14] hover:border-cyan-400/50'
          }`}
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wider text-cyan-300">
              {scenario.category}
            </span>
            <span className="rounded-full bg-white/5 px-3 py-1 text-xs text-slate-400">
              {scenario.difficulty}
            </span>
          </div>

          <h4 className="mt-4 font-semibold text-white">
            {scenario.title}
          </h4>

          <p className="mt-2 text-sm text-slate-400">
            {scenario.description}
          </p>

          <p className="mt-4 text-sm font-semibold text-cyan-300">
            {selectedScenario?.id === scenario.id
              ? 'Scenario Selected'
              : 'Start Simulation ?'}
          </p>
        </button>
      ))}

    </div>
  )}

  {selectedScenario && (
    <div className="mt-6 rounded-xl border border-cyan-400/20 bg-[#080b14] p-5">

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider text-cyan-300">
            Active Simulation
          </p>
          <h4 className="mt-2 text-lg font-bold text-white">
            {selectedScenario.title}
          </h4>
        </div>

        <span className="rounded-full bg-cyan-400/10 px-3 py-1 text-xs text-cyan-300">
          {selectedScenario.difficulty}
        </span>
      </div>

      <div className="mt-5 rounded-xl bg-white/5 p-4">
        <p className="text-sm text-slate-400">
          Scenario
        </p>
        <p className="mt-2 text-sm text-slate-200">
          {selectedScenario.description}
        </p>
      </div>

      <h5 className="mt-6 font-semibold text-white">
        {selectedScenario.question}
      </h5>

      <div className="mt-4 space-y-3">
        {selectedScenario.options.map((option: any) => (
          <button
            key={option.id}
            type="button"
            disabled={!!simulationResult || simulationLoading}
            onClick={() => setSelectedAnswer(option.id)}
            className={`w-full rounded-xl border p-4 text-left text-sm transition ${
              selectedAnswer === option.id
                ? 'border-cyan-400 bg-cyan-400/10 text-cyan-200'
                : 'border-white/10 bg-[#0c1424] text-slate-300 hover:border-cyan-400/40'
            } disabled:cursor-not-allowed`}
          >
            <span className="mr-3 font-bold text-cyan-300">
              {option.id}.
            </span>
            {option.text}
          </button>
        ))}
      </div>

      {!simulationResult && (
        <button
          type="button"
          onClick={submitSimulationAnswer}
          disabled={!selectedAnswer || simulationLoading}
          className="mt-6 rounded-xl bg-cyan-400 px-6 py-3 font-semibold text-slate-950 hover:bg-cyan-300 disabled:cursor-not-allowed disabled:opacity-40"
        >
          {simulationLoading ? 'Evaluating Answer...' : 'Submit Answer'}
        </button>
      )}

      {simulationResult && (
        <div className={`mt-6 rounded-xl border p-5 ${
          simulationResult.is_correct
            ? 'border-green-400/30 bg-green-400/5'
            : 'border-red-400/30 bg-red-400/5'
        }`}>

          <h5 className={`text-lg font-bold ${
            simulationResult.is_correct
              ? 'text-green-400'
              : 'text-red-400'
          }`}>
            {simulationResult.message}
          </h5>

          <p className="mt-3 text-sm text-slate-300">
            Your answer: {simulationResult.selected_answer}
          </p>

          <p className="mt-1 text-sm text-slate-300">
            Correct answer: {simulationResult.correct_answer}
          </p>

          <div className="mt-4 rounded-lg bg-white/5 p-4">
            <p className="font-semibold text-cyan-300">
              Learning Explanation
            </p>
            <p className="mt-2 text-sm text-slate-300">
              {simulationResult.explanation}
            </p>
          </div>

          <div className="mt-4 rounded-lg bg-white/5 p-4">
            <p className="font-semibold text-green-300">
              Security Recommendation
            </p>
            <p className="mt-2 text-sm text-slate-300">
              {simulationResult.safety_tip}
            </p>
          </div>

          <p className="mt-4 text-2xl font-bold text-white">
            {simulationResult.score} / 1
            <span className="ml-2 text-sm font-normal text-slate-400">
              Simulation Score
            </span>
          </p>

          <button
            type="button"
            onClick={() => {
              setSelectedScenario(null)
              setSelectedAnswer('')
              setSimulationResult(null)
              setSimulationError('')
            }}
            className="mt-5 rounded-xl border border-cyan-400/40 px-5 py-2 text-sm font-semibold text-cyan-300 hover:bg-cyan-400/10"
          >
            Choose Another Simulation
          </button>

        </div>
      )}

    </div>
  )}

</section>


 {/* Password Strength Checker */}
  <section className="mx-5 mt-6 rounded-2xl border border-purple-400/20 bg-[#0c1424] p-6 md:mx-8">
  <div className="mb-5 flex items-center gap-3">
    <div className="rounded-xl bg-purple-400/10 p-3 text-purple-300">
      <LockKeyhole size={25} />
    </div>
    <div>
      <h3 className="text-lg font-semibold">
        Password Strength Checker
      </h3>
      <p className="text-sm text-slate-400">
        Evaluate password strength and improve your account security.
      </p>
    </div>
  </div>

  <div>
    <label className="text-sm text-slate-300">
      Enter Password
    </label>

    <div className="mt-2 flex gap-2">
      <input
        type={showPassword ? 'text' : 'password'}
        value={password}
        onChange={(e) => {
          setPassword(e.target.value)
          setPasswordResult(null)
        }}
        placeholder="Enter a password to analyse"
        className="min-w-0 flex-1 rounded-xl border border-white/10 bg-[#080b14] px-4 py-3 text-white outline-none focus:border-purple-400"
      />

      <button
        type="button"
        onClick={() => setShowPassword(!showPassword)}
        className="rounded-xl border border-white/10 bg-[#080b14] px-4 text-sm text-purple-300 hover:bg-purple-400/10"
      >
        {showPassword ? 'Hide' : 'Show'}
      </button>
    </div>
  </div>

  <button
    type="button"
    onClick={checkPasswordStrength}
    disabled={!password}
    className="mt-5 rounded-xl bg-purple-400 px-6 py-3 font-semibold text-slate-950 hover:bg-purple-300 disabled:opacity-50"
  >
    Check Password Strength
  </button>

  {passwordResult && (
    <div className="mt-5 rounded-xl border border-white/10 bg-[#080b14] p-5">
      <div className="flex items-center justify-between">
        <h4 className="text-lg font-bold text-purple-300">
          Password Analysis
        </h4>
        <span className={`font-semibold ${
          passwordResult.strength === 'Strong'
            ? 'text-green-400'
            : passwordResult.strength === 'Moderate'
            ? 'text-yellow-400'
            : 'text-red-400'
        }`}>
          {passwordResult.strength}
        </span>
      </div>

      <p className="mt-3 text-sm text-slate-300">
        Strength Score: {passwordResult.score}/6
      </p>

      <div className="mt-3 h-2 overflow-hidden rounded-full bg-slate-800">
        <div
          className={`h-full rounded-full transition-all duration-500 ${
            passwordResult.strength === 'Strong'
              ? 'bg-green-400'
              : passwordResult.strength === 'Moderate'
              ? 'bg-yellow-400'
              : 'bg-red-400'
          }`}
          style={{ width: `${(passwordResult.score / 6) * 100}%` }}
        />
      </div>

      <h5 className="mt-5 font-semibold text-slate-200">
        Recommendations
      </h5>

      {passwordResult.suggestions.length > 0 ? (
        <ul className="mt-3 space-y-2">
          {passwordResult.suggestions.map((suggestion, index) => (
            <li key={index} className="text-sm text-slate-400">
              • {suggestion}
            </li>
          ))}
        </ul>
      ) : (
        <p className="mt-3 text-sm text-green-400">
          Your password meets all the selected strength checks.
        </p>
      )}
    </div>
  )}

  <p className="mt-4 text-xs text-slate-500">
    Privacy Notice: Password analysis happens locally in your browser.
    Your password is not sent to the backend or stored.
  </p>
</section>


{/* Data Breach Checker */}
<section className="mx-5 mt-6 rounded-2xl border border-red-400/20 bg-[#0c1424] p-6 md:mx-8">
  <div className="mb-5 flex items-center gap-3">
    <div className="rounded-xl bg-red-400/10 p-3 text-red-300">
      <ShieldAlert size={25} />
    </div>
    <div>
      <h3 className="text-lg font-semibold">
        Data Breach Checker
      </h3>
      <p className="text-sm text-slate-400">
        Check whether an email address appears in known data breaches.
      </p>
    </div>
  </div>

  <label className="text-sm text-slate-300">
    Email Address
    <input
      type="email"
      value={breachEmail}
      onChange={(e) => {
        setBreachEmail(e.target.value)
        setBreachResult(null)
        setBreachError('')
      }}
      placeholder="Enter your email address"
      className="mt-2 w-full rounded-xl border border-white/10 bg-[#080b14] px-4 py-3 text-white outline-none focus:border-red-400"
    />
  </label>

  <button
    type="button"
    onClick={checkDataBreach}
    disabled={breachScanning}
    className="mt-5 rounded-xl bg-red-400 px-6 py-3 font-semibold text-slate-950 hover:bg-red-300 disabled:opacity-50"
  >
    {breachScanning ? 'Checking Breaches...' : 'Check for Data Breaches'}
  </button>

  {breachError && (
    <p className="mt-4 text-sm text-red-400">
      {breachError}
    </p>
  )}

  {breachResult && (
    <div className="mt-5 rounded-xl border border-white/10 bg-[#080b14] p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h4 className="text-lg font-bold text-white">
          Scan Results
        </h4>

        <span className={`rounded-full px-3 py-1 text-sm font-semibold ${
          breachResult.breached
            ? 'bg-red-400/10 text-red-400'
            : 'bg-green-400/10 text-green-400'
        }`}>
          {breachResult.breached
            ? 'Breach Detected'
            : 'No Known Breaches'}
        </span>
      </div>

      <p className="mt-3 text-sm text-slate-300">
        Email: {breachResult.email}
      </p>

      <p className="mt-2 text-sm text-slate-300">
        Breaches Found: {breachResult.breach_count}
      </p>


{breachResult.demo_mode && (
  <div className="mt-4 rounded-xl border border-yellow-400/20 bg-yellow-400/5 p-4">
    <p className="font-semibold text-yellow-300">
      DEMONSTRATION MODE
    </p>
    <p className="mt-2 text-sm text-slate-400">
      These are simulated sample records from the PHONEGUARD AI
      local demonstration database. They are not verified real-world
      breach findings.
    </p>
  </div>
)}


      <p className="mt-3 text-sm text-slate-400">
        {breachResult.message}
      </p>

      {breachResult.breaches?.map((breach: any, index: number) => (
        <div
          key={`${breach.name}-${index}`}
          className="mt-4 rounded-xl border border-red-400/20 bg-red-400/5 p-4"
        >
          <h5 className="font-semibold text-red-300">
            {breach.title || breach.name}
          </h5>

          <p className="mt-2 text-sm text-slate-400">
            Domain: {breach.domain || 'Not available'}
          </p>

          <p className="mt-1 text-sm text-slate-400">
            Breach Date: {breach.breach_date || 'Not available'}
          </p>

          <p className="mt-3 text-sm font-medium text-slate-300">
            Exposed Data Categories
          </p>

          <div className="mt-2 flex flex-wrap gap-2">
            {breach.data_exposed?.map((item: string) => (
              <span
                key={item}
                className="rounded-lg bg-white/5 px-3 py-1 text-xs text-slate-300"
              >
                {item}
              </span>
            ))}
          </div>

          <p className="mt-3 text-xs text-slate-500">
            Verified breach: {breach.is_verified ? 'Yes' : 'No'}
          </p>
        </div>
      ))}
    </div>
  )}

  <p className="mt-4 text-xs text-slate-500">
  This module uses a local demonstration database. It does not
  verify real-world data breaches. Never enter your email password.
</p>
</section>


{/* Wi-Fi Security Assessment */}
<section className="mx-5 mt-6 rounded-2xl border border-cyan-400/20 bg-[#0c1424] p-6 md:mx-8">
  <div className="mb-5 flex items-center gap-3">
    <div className="rounded-xl bg-cyan-400/10 p-3 text-cyan-300">
      <Wifi size={25} />
    </div>
    <div>
      <h3 className="text-lg font-semibold">
        Wi-Fi Security Assessment
      </h3>
      <p className="text-sm text-slate-400">
        Evaluate your Wi-Fi security configuration and identify potential risks.
      </p>
    </div>
  </div>

  <div>
    <label className="text-sm text-slate-300">
      Wi-Fi Encryption Type
    </label>
    <select
      value={wifiEncryption}
      onChange={(e) => {
        setWifiEncryption(e.target.value)
        setWifiResult(null)
      }}
      className="mt-2 w-full rounded-xl border border-white/10 bg-[#080b14] px-4 py-3 text-white outline-none focus:border-cyan-400"
    >
      <option value="WPA3">WPA3</option>
      <option value="WPA2">WPA2</option>
      <option value="WPA">WPA</option>
      <option value="WEP">WEP</option>
      <option value="OPEN">Open Network (No Encryption)</option>
    </select>
  </div>

  <div className="mt-5 space-y-4">
    <label className="flex items-center justify-between gap-3 text-sm text-slate-300">
      <span>Is the network password-protected?</span>
      <input
        type="checkbox"
        checked={wifiPasswordProtected}
        onChange={(e) => {
          setWifiPasswordProtected(e.target.checked)
          setWifiResult(null)
        }}
        className="h-5 w-5 accent-cyan-400"
      />
    </label>

    <label className="flex items-center justify-between gap-3 text-sm text-slate-300">
      <span>Is WPS enabled?</span>
      <input
        type="checkbox"
        checked={wifiWpsEnabled}
        onChange={(e) => {
          setWifiWpsEnabled(e.target.checked)
          setWifiResult(null)
        }}
        className="h-5 w-5 accent-cyan-400"
      />
    </label>

    <label className="flex items-center justify-between gap-3 text-sm text-slate-300">
      <span>Are default router credentials in use?</span>
      <input
        type="checkbox"
        checked={wifiDefaultCredentials}
        onChange={(e) => {
          setWifiDefaultCredentials(e.target.checked)
          setWifiResult(null)
        }}
        className="h-5 w-5 accent-cyan-400"
      />
    </label>

    <label className="flex items-center justify-between gap-3 text-sm text-slate-300">
      <span>Is the router firmware outdated?</span>
      <input
        type="checkbox"
        checked={wifiFirmwareOutdated}
        onChange={(e) => {
          setWifiFirmwareOutdated(e.target.checked)
          setWifiResult(null)
        }}
        className="h-5 w-5 accent-cyan-400"
      />
    </label>
  </div>

  <button
    type="button"
    onClick={assessWifi}
    disabled={wifiScanning}
    className="mt-6 rounded-xl bg-cyan-400 px-6 py-3 font-semibold text-slate-950 hover:bg-cyan-300 disabled:opacity-50"
  >
    {wifiScanning ? 'Assessing Wi-Fi...' : 'Assess Wi-Fi Security'}
  </button>

  {wifiError && (
    <p className="mt-4 text-sm text-red-400">
      {wifiError}
    </p>
  )}

  {wifiResult && (
    <div className="mt-5 rounded-xl border border-white/10 bg-[#080b14] p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h4 className="text-lg font-bold text-white">
          Assessment Results
        </h4>

        <span className={`rounded-full px-3 py-1 text-sm font-semibold ${
          wifiResult.risk_level === 'Low'
            ? 'bg-green-400/10 text-green-400'
            : wifiResult.risk_level === 'Moderate'
            ? 'bg-yellow-400/10 text-yellow-400'
            : wifiResult.risk_level === 'High'
            ? 'bg-orange-400/10 text-orange-400'
            : 'bg-red-400/10 text-red-400'
        }`}>
          {wifiResult.risk_level} Risk
        </span>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2">
        <div className="rounded-xl bg-white/5 p-4">
          <p className="text-sm text-slate-400">Security Risk Score</p>
          <p className="mt-2 text-3xl font-bold text-cyan-300">
            {wifiResult.risk_score}/100
          </p>
        </div>

        <div className="rounded-xl bg-white/5 p-4">
          <p className="text-sm text-slate-400">Encryption</p>
          <p className="mt-2 text-2xl font-bold text-white">
            {wifiResult.encryption}
          </p>
        </div>
      </div>

      <div className="mt-5">
        <h5 className="font-semibold text-white">
          Security Observations
        </h5>
        <ul className="mt-2 list-disc space-y-2 pl-5 text-sm text-slate-300">
          {wifiResult.observations?.map((item: string, index: number) => (
            <li key={index}>{item}</li>
          ))}
        </ul>
      </div>

      <div className="mt-5">
        <h5 className="font-semibold text-cyan-300">
          Security Recommendations
        </h5>
        <ul className="mt-2 list-disc space-y-2 pl-5 text-sm text-slate-300">
          {wifiResult.recommendations?.map((item: string, index: number) => (
            <li key={index}>{item}</li>
          ))}
        </ul>
      </div>

      <p className="mt-5 text-xs text-slate-500">
        {wifiResult.note}
      </p>
    </div>
  )}

  <p className="mt-4 text-xs text-slate-500">
    This is a rule-based assessment using the settings you provide.
    It does not scan or verify your actual Wi-Fi router.
  </p>
</section>




          <div id="dashboard" className="mx-auto max-w-7xl space-y-8 p-5 md:p-8">
            <section className="relative overflow-hidden rounded-3xl border border-cyan-400/20 bg-gradient-to-r from-[#10243a] via-[#142039] to-[#241638] p-7 md:p-10">
              <div className="absolute -right-10 -top-20 h-64 w-64 rounded-full bg-cyan-400/10 blur-3xl" />
              <div className="absolute bottom-0 right-1/4 h-40 w-40 rounded-full bg-purple-500/10 blur-3xl" />

              <div className="relative flex flex-col justify-between gap-7 md:flex-row md:items-center">
                <div className="max-w-xl">
                  <div className="mb-4 inline-flex items-center gap-2 rounded-full border border-emerald-400/20 bg-emerald-400/10 px-3 py-1.5 text-xs text-emerald-300">
                    <span className="h-2 w-2 rounded-full bg-emerald-400" />
                    SECURITY SYSTEM ONLINE
                  </div>
                  <h2 className="text-3xl font-bold leading-tight md:text-4xl">
                    Intelligent Security.
                    <br />
                    <span className="text-cyan-300">Smarter Protection.</span>
                  </h2>
                  <p className="mt-4 max-w-lg text-sm leading-6 text-slate-300">
                    Welcome to PHONEGUARD AI. Monitor security indicators
                    and analyse potential smartphone threats with machine
                    learning.
                  </p>
                  <a href="#modules" className="mt-6 inline-flex items-center gap-2 rounded-xl bg-cyan-400 px-5 py-3 text-sm font-bold text-slate-950 transition hover:bg-cyan-300">
                    Explore Security Modules
                    <ChevronRight size={17} />
                  </a>
                </div>

                <div className="flex h-40 w-40 shrink-0 items-center justify-center self-center rounded-full border border-cyan-300/20 bg-cyan-300/5 shadow-[0_0_60px_rgba(34,211,238,0.12)] md:mr-10">
                  <div className="flex h-28 w-28 items-center justify-center rounded-full border border-cyan-300/30 bg-[#0c1d30] text-cyan-300 shadow-[0_0_35px_rgba(34,211,238,0.2)]">
                    <Shield size={65} strokeWidth={1.3} />
                  </div>
                </div>
              </div>
            </section>

            <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
              <div className="rounded-2xl border border-white/10 bg-[#101726] p-5">
                <div className="flex items-center justify-between">
                  <span className="text-sm text-slate-400">ML Modules</span>
                  <Zap className="text-cyan-300" size={20} />
                </div>
                <p className="mt-4 text-3xl font-bold">03</p>
                <p className="mt-2 text-xs text-emerald-400">Integrated and tested</p>
              </div>

              <div className="rounded-2xl border border-white/10 bg-[#101726] p-5">
                <div className="flex items-center justify-between">
                  <span className="text-sm text-slate-400">System Status</span>
                  <ShieldCheck className="text-emerald-400" size={20} />
                </div>
                <p className={`mt-4 text-2xl font-bold ${backendStatus === 'Online' ? 'text-emerald-400' : backendStatus === 'Offline' ? 'text-red-400' : 'text-yellow-400'}`}>
                  {backendStatus}
                </p>
                <p className="mt-2 text-xs text-slate-500">
                  {backendStatus === 'Online'
                    ? 'Django backend connected successfully'
                    : backendStatus === 'Offline'
                      ? 'Unable to connect to Django backend'
                      : 'Checking backend connection...'}
                </p>
              </div>

              <div className="rounded-2xl border border-white/10 bg-[#101726] p-5">
                <div className="flex items-center justify-between">
                  <span className="text-sm text-slate-400">Threat Alerts</span>
                  <ShieldAlert className="text-orange-400" size={20} />
                </div>
                <p className="mt-4 text-3xl font-bold">--</p>
                <p className="mt-2 text-xs text-slate-500">Live monitoring not connected</p>
              </div>

              <div className="rounded-2xl border border-white/10 bg-[#101726] p-5">
                <div className="flex items-center justify-between">
                  <span className="text-sm text-slate-400">Protection Status</span>
                  <LockKeyhole className="text-purple-300" size={20} />
                </div>
                <p className="mt-4 text-2xl font-bold">Ready</p>
                <p className="mt-2 text-xs text-slate-500">Analysis available on demand</p>
              </div>
            </section>

            <section id="modules">
              <div className="mb-5 flex items-end justify-between">
                <div>
                  <p className="text-xs font-semibold uppercase tracking-widest text-cyan-400">
                    INTELLIGENT PROTECTION
                  </p>
                  <h2 className="mt-2 text-2xl font-bold">Security Modules</h2>
                  <p className="mt-2 text-sm text-slate-400">
                    Machine learning-powered security analysis.
                  </p>
                </div>
                <span className="hidden text-xs text-slate-500 sm:block">03 active modules</span>
              </div>

              <div className="grid gap-4 md:grid-cols-2">
                {modules.map((module) => {
                  const Icon = module.icon
                  const active = module.status === 'Active'

                  return (
                    <div key={module.title} className="group rounded-2xl border border-white/10 bg-[#101726] p-5 transition duration-300 hover:-translate-y-1 hover:border-cyan-400/30 hover:shadow-[0_12px_40px_rgba(34,211,238,0.07)]">
                      <div className="flex items-start justify-between">
                        <div className={`rounded-xl p-3 ${module.color === 'cyan' ? 'bg-cyan-400/10 text-cyan-300' : module.color === 'purple' ? 'bg-purple-400/10 text-purple-300' : module.color === 'blue' ? 'bg-blue-400/10 text-blue-300' : 'bg-orange-400/10 text-orange-300'}`}>
                          <Icon size={24} />
                        </div>
                        <span className={`rounded-full px-3 py-1 text-xs ${active ? 'bg-emerald-400/10 text-emerald-300' : 'bg-orange-400/10 text-orange-300'}`}>
                          {module.status}
                        </span>
                      </div>
                      <h3 className="mt-5 text-lg font-semibold">{module.title}</h3>
                      <p className="mt-2 min-h-10 text-sm leading-5 text-slate-400">
                        {module.description}
                      </p>
                      <div className="mt-5 flex items-center justify-between border-t border-white/10 pt-4">
                        <span className="text-xs text-slate-500">
                          {active ? 'Model integrated' : 'Under development'}
                        </span>
                        <span className="inline-flex items-center gap-1 text-sm text-cyan-300 transition group-hover:gap-2">
                          {active ? 'Available soon' : 'Coming soon'}
                          <ArrowUpRight size={15} />
                        </span>
                      </div>
                    </div>
                  )
                })}
              </div>
            </section>

            {/* ====================================== */}
{/* PHONEGUARD AI - SECURITY CHAT ASSISTANT */}
{/* ====================================== */}

<section id="ai-assistant" className="scroll-mt-8">

  <div className="mb-5">
    <p className="text-xs font-semibold uppercase tracking-widest text-violet-400">
      LOCAL ARTIFICIAL INTELLIGENCE
    </p>

    <h2 className="mt-2 text-2xl font-bold">
      PHONEGUARD <span className="text-violet-400">AI Assistant</span>
    </h2>

    <p className="mt-2 text-sm text-slate-400">
      Your intelligent cybersecurity companion powered by local AI.
    </p>
  </div>

  <div className="overflow-hidden rounded-2xl border border-violet-400/20 bg-gradient-to-br from-[#11142a] via-[#0c1424] to-[#17152d] shadow-[0_0_35px_rgba(180,92,255,0.07)]">

    {/* Assistant Header */}

    <div className="flex items-center justify-between border-b border-white/10 p-5">

      <div className="flex items-center gap-3">

        <div className="rounded-xl bg-violet-400/10 p-3 text-violet-300">
          <Bot size={25} />
        </div>

        <div>
          <h3 className="font-semibold text-white">
            PHONEGUARD AI
          </h3>

          <p className="mt-1 flex items-center gap-2 text-xs text-emerald-400">
            <span className="h-2 w-2 animate-pulse rounded-full bg-emerald-400"></span>
            Local AI Assistant
          </p>
        </div>

      </div>

      <div className="hidden items-center gap-2 rounded-full border border-violet-400/20 bg-violet-400/10 px-3 py-2 text-xs text-violet-300 sm:flex">
        <Sparkles size={14} />
        LLAMA 3.2
      </div>

    </div>

    {/* Chat Messages */}

    <div className="max-h-[420px] min-h-[250px] space-y-4 overflow-y-auto p-5">

      {aiMessages.map((message, index) => (

        <div
          key={index}
          className={`flex ${message.role === 'user' ? 'justify-end' : 'justify-start'}`}
        >

          <div
            className={`max-w-[85%] rounded-2xl px-4 py-3 text-sm leading-6 ${
              message.role === 'user'
                ? 'rounded-br-sm border border-cyan-400/20 bg-cyan-400/10 text-cyan-100'
                : 'rounded-bl-sm border border-violet-400/20 bg-violet-400/10 text-slate-200'
            }`}
          >

            {message.role === 'assistant' && (
              <p className="mb-2 flex items-center gap-2 text-xs font-semibold text-violet-300">
                <Bot size={14} />
                PHONEGUARD AI
              </p>
            )}

            <p className="whitespace-pre-wrap">
              {message.content}
            </p>

          </div>

        </div>

      ))}

      {aiLoading && (
        <div className="flex justify-start">
          <div className="flex items-center gap-3 rounded-2xl border border-violet-400/20 bg-violet-400/10 px-4 py-3 text-sm text-violet-300">
            <Sparkles size={16} className="animate-pulse" />
            PHONEGUARD AI is thinking...
          </div>
        </div>
      )}

    </div>

    {/* Error Message */}

    {aiError && (
      <div className="mx-5 mb-3 rounded-xl border border-red-400/20 bg-red-400/10 px-4 py-3 text-sm text-red-300">
        {aiError}
      </div>
    )}

    {/* Message Input */}

    <div className="border-t border-white/10 bg-black/10 p-4">

      <form
        className="flex items-center gap-3"
        onSubmit={(event) => {
          event.preventDefault()
          sendAiMessage()
        }}
      >

        <input
          type="text"
          value={aiMessage}
          onChange={(event) => setAiMessage(event.target.value)}
          placeholder="Ask PHONEGUARD AI about cybersecurity..."
          maxLength={2000}
          className="min-w-0 flex-1 rounded-xl border border-white/10 bg-[#080b14] px-4 py-3 text-sm text-white outline-none transition placeholder:text-slate-500 focus:border-violet-400/50 focus:ring-2 focus:ring-violet-400/10"
          disabled={aiLoading}
        />

        <button
          type="submit"
          disabled={!aiMessage.trim() || aiLoading}
          className="flex shrink-0 items-center gap-2 rounded-xl bg-gradient-to-r from-violet-600 to-cyan-500 px-4 py-3 text-sm font-semibold text-white transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <Send size={17} />
          <span className="hidden sm:inline">Send</span>
        </button>

      </form>

      <p className="mt-3 text-center text-xs text-slate-500">
        Powered by Ollama · Llama 3.2 · Local AI inference
      </p>

    </div>

  </div>

</section>

            <section id="activity" className="rounded-2xl border border-white/10 bg-[#101726] p-6">
              <div className="mb-6 flex items-center justify-between">
                <div>
                  <h2 className="text-xl font-bold">Security Activity</h2>
                  <p className="mt-1 text-sm text-slate-400">
                    System events and module availability.
                  </p>
                </div>
                <Activity className="text-cyan-300" size={22} />
              </div>

              <div className="space-y-5">
                {activities.map((item) => (
                  <div key={item.title} className="flex gap-4">
                    <div className={`mt-1 h-2.5 w-2.5 shrink-0 rounded-full ${item.type === 'success' ? 'bg-emerald-400' : 'bg-cyan-400'}`} />
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <p className="text-sm font-medium">{item.title}</p>
                        <span className="text-xs text-slate-500">{item.time}</span>
                      </div>
                      <p className="mt-1 text-xs text-slate-400">{item.detail}</p>
                    </div>
                  </div>
                ))}
              </div>
            </section>

            <footer className="border-t border-white/10 py-5 text-center text-xs text-slate-500">
              PHONEGUARD AI · Intelligent Smartphone Security and Privacy Protection
            </footer>
          </div>
        </main>
      </div>
    </div>
  )
}

export default App
