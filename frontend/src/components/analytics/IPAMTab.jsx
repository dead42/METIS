import { PieChart, Pie, Cell, BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts'
import { useTheme } from '../../contexts/ThemeContext'
import { COLORS, tooltipStyle } from './chartStyles'

function IPAMTab({ ipamAnalytics }) {
  const { isDarkMode } = useTheme()

  if (!ipamAnalytics) return null

  return (
    <div className="space-y-6">
      {/* IPAM Key Metrics */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="stat-card">
          <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Total Entries</p>
          <p className={`text-3xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{ipamAnalytics.totalEntries}</p>
        </div>
        <div className="stat-card">
          <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Subnets</p>
          <p className="text-3xl font-bold text-blue-500">{ipamAnalytics.subnetsCount}</p>
        </div>
        <div className="stat-card">
          <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Individual IPs</p>
          <p className="text-3xl font-bold text-purple-500">{ipamAnalytics.individualIPsCount}</p>
        </div>
        <div className="stat-card">
          <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Documentation Rate</p>
          <p className="text-3xl font-bold text-green-500">{ipamAnalytics.documentationRate}%</p>
          <p className={`text-xs mt-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>{ipamAnalytics.entriesWithDescription} with descriptions</p>
        </div>
        <div className="stat-card">
          <p className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Comment Coverage</p>
          <p className="text-3xl font-bold text-teal-500">{ipamAnalytics.commentRate}%</p>
          <p className={`text-xs mt-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>{ipamAnalytics.entriesWithComments} with comments</p>
        </div>
      </div>

      {/* IPAM Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {ipamAnalytics.deviceTypeData.length > 0 && (
          <div className="card">
            <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Device Type Distribution</h3>
            <ResponsiveContainer width="100%" height={300}>
              <PieChart>
                <Pie data={ipamAnalytics.deviceTypeData} cx="50%" cy="50%" labelLine={false}
                  label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                  outerRadius={100} fill="#8884d8" dataKey="value">
                  {ipamAnalytics.deviceTypeData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        )}

        {ipamAnalytics.osData.length > 0 && (
          <div className="card">
            <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Operating System Distribution</h3>
            <ResponsiveContainer width="100%" height={300}>
              <BarChart data={ipamAnalytics.osData}>
                <CartesianGrid strokeDasharray="3 3" stroke={isDarkMode ? '#2a2a2a' : '#e5e7eb'} />
                <XAxis dataKey="name" stroke={isDarkMode ? '#9ca3af' : '#6b7280'} angle={-45} textAnchor="end" height={80} />
                <YAxis stroke={isDarkMode ? '#9ca3af' : '#6b7280'} />
                <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
                <Bar dataKey="value" fill="#8b5cf6" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>

      {/* VLAN Distribution */}
      {ipamAnalytics.vlanData.length > 0 && (
        <div className="card">
          <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>VLAN Distribution (Top 15)</h3>
          <ResponsiveContainer width="100%" height={350}>
            <BarChart data={ipamAnalytics.vlanData}>
              <CartesianGrid strokeDasharray="3 3" stroke={isDarkMode ? '#2a2a2a' : '#e5e7eb'} />
              <XAxis dataKey="name" stroke={isDarkMode ? '#9ca3af' : '#6b7280'} angle={-45} textAnchor="end" height={80} />
              <YAxis stroke={isDarkMode ? '#9ca3af' : '#6b7280'} />
              <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
              <Bar dataKey="value" fill="#00d4aa" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}

      {/* Monitoring Coverage */}
      {ipamAnalytics.monitoringCoverage && (
        <div className="card">
          <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Monitoring Coverage</h3>
          <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
            {[
              { label: 'Elastic', rate: ipamAnalytics.monitoringCoverage.elastic, count: ipamAnalytics.monitoringCoverage.elasticCount, color: 'text-blue-500' },
              { label: 'HX', rate: ipamAnalytics.monitoringCoverage.hx, count: ipamAnalytics.monitoringCoverage.hxCount, color: 'text-orange-500' },
              { label: 'Sysmon', rate: ipamAnalytics.monitoringCoverage.sysmon, count: ipamAnalytics.monitoringCoverage.sysmonCount, color: 'text-purple-500' },
              { label: 'Vuln Scan', rate: ipamAnalytics.monitoringCoverage.vulnScan, count: ipamAnalytics.monitoringCoverage.vulnScanCount, color: 'text-teal-500' },
              { label: 'KTC', rate: ipamAnalytics.monitoringCoverage.ktc, count: ipamAnalytics.monitoringCoverage.ktcCount, color: 'text-pink-500' },
            ].map(item => (
              <div key={item.label} className={`p-3 rounded-lg text-center ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                <p className={`text-2xl font-bold ${item.color}`}>{item.rate}%</p>
                <p className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{item.label}</p>
                <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>{item.count} / {ipamAnalytics.totalEntries}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Criticality & Security Zone Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {ipamAnalytics.criticalityData && ipamAnalytics.criticalityData.length > 0 && (
          <div className="card">
            <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Criticality Distribution</h3>
            <ResponsiveContainer width="100%" height={300}>
              <PieChart>
                <Pie data={ipamAnalytics.criticalityData} cx="50%" cy="50%" labelLine={false}
                  label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                  outerRadius={100} fill="#8884d8" dataKey="value">
                  {ipamAnalytics.criticalityData.map((entry, index) => {
                    const critColors = ['#ef4444', '#f97316', '#eab308', '#22c55e']
                    return <Cell key={`cell-${index}`} fill={critColors[index % critColors.length]} />
                  })}
                </Pie>
                <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        )}

        {ipamAnalytics.securityZoneData && ipamAnalytics.securityZoneData.length > 0 && (
          <div className="card">
            <h3 className={`text-xl font-bold mb-6 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Security Zone Distribution</h3>
            <ResponsiveContainer width="100%" height={300}>
              <PieChart>
                <Pie data={ipamAnalytics.securityZoneData} cx="50%" cy="50%" labelLine={false}
                  label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                  outerRadius={100} fill="#8884d8" dataKey="value">
                  {ipamAnalytics.securityZoneData.map((entry, index) => {
                    const zoneColors = ['#14b8a6', '#3b82f6', '#8b5cf6', '#6366f1', '#ef4444', '#f59e0b']
                    return <Cell key={`cell-${index}`} fill={zoneColors[index % zoneColors.length]} />
                  })}
                </Pie>
                <Tooltip contentStyle={tooltipStyle(isDarkMode)} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>

      {/* Subnet Utilization */}
      {ipamAnalytics.subnetUtilization.length > 0 && (
        <div className="card">
          <h3 className={`text-xl font-bold mb-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Subnet Utilization (Top 10)</h3>
          <p className={`text-sm mb-6 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Percentage of IP addresses allocated in each subnet</p>
          <div className="space-y-4">
            {ipamAnalytics.subnetUtilization.map((subnet, idx) => (
              <div key={idx} className={`p-4 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                <div className="flex justify-between items-center mb-2">
                  <div>
                    <p className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{subnet.name}</p>
                    <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{subnet.subnet}</p>
                  </div>
                  <div className="text-right">
                    <p className={`text-xl font-bold ${
                      subnet.utilization > 80 ? 'text-red-500' :
                      subnet.utilization > 60 ? 'text-teal-500' :
                      subnet.utilization > 40 ? 'text-yellow-500' :
                      'text-green-500'
                    }`}>{subnet.utilization}%</p>
                    <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>{subnet.allocated} / {subnet.total} IPs</p>
                  </div>
                </div>
                <div className={`w-full h-2 rounded-full overflow-hidden ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-200'}`}>
                  <div className={`h-full transition-all ${
                    subnet.utilization > 80 ? 'bg-red-500' :
                    subnet.utilization > 60 ? 'bg-teal-500' :
                    subnet.utilization > 40 ? 'bg-yellow-500' :
                    'bg-green-500'
                  }`} style={{ width: `${Math.min(subnet.utilization, 100)}%` }} />
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}

export default IPAMTab
