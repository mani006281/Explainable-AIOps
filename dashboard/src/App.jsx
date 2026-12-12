import { useState } from 'react'
import Sidebar from './components/Sidebar'
import OverviewPage from './pages/OverviewPage'
import AnomalyMonitorPage from './pages/AnomalyMonitorPage'
import IncidentsPage from './pages/IncidentsPage'
import ExplainabilityPage from './pages/ExplainabilityPage'
import LogExplorerPage from './pages/LogExplorerPage'
import SystemHealthPage from './pages/SystemHealthPage'
import { useDashboardData } from './hooks/useDashboardData'

export default function App() {
  const [activePage, setActivePage] = useState('overview')
  const [selectedIncident, setSelectedIncident] = useState(null)

  const dashboardData = useDashboardData()

  const backendOnline = !!dashboardData.health && !dashboardData.healthError

  const handleSelectIncident = (incident) => {
    setSelectedIncident(incident)
    setActivePage('explainability')
  }

  const handleNavigate = (page) => {
    setActivePage(page)
  }

  const renderPage = () => {
    switch (activePage) {
      case 'overview':
        return <OverviewPage data={dashboardData} onNavigate={handleNavigate} />
      case 'anomaly':
        return <AnomalyMonitorPage data={dashboardData} />
      case 'incidents':
        return <IncidentsPage data={dashboardData} onSelectIncident={handleSelectIncident} />
      case 'explainability':
        return <ExplainabilityPage data={dashboardData} preSelectedIncident={selectedIncident} />
      case 'logs':
        return <LogExplorerPage />
      case 'health':
        return <SystemHealthPage data={dashboardData} />
      default:
        return <OverviewPage data={dashboardData} onNavigate={handleNavigate} />
    }
  }

  return (
    <div className="app-layout">
      <Sidebar
        activePage={activePage}
        onNavigate={handleNavigate}
        backendOnline={backendOnline}
      />
      <main className="main-content">
        {renderPage()}
      </main>
    </div>
  )
}
