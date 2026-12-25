import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { Layout } from './components/Layout.tsx';
import { Dashboard } from './pages/Dashboard.tsx';
import { NewScan } from './pages/NewScan.tsx';
import { ScanResults } from './pages/ScanResults.tsx';
import { FindingDetails } from './pages/FindingDetails.tsx';
import { ScanHistory } from './pages/ScanHistory.tsx';
import { Reports } from './pages/Reports.tsx';
import { Schedules } from './pages/Schedules.tsx';
import { WebhookAlerts } from './pages/WebhookAlerts.tsx';

export default function App() {
  return (
    <BrowserRouter>
      <Layout>
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/scan/new" element={<NewScan />} />
          <Route path="/scans/:id" element={<ScanResults />} />
          <Route path="/scans/:id/findings/:findingId" element={<FindingDetails />} />
          <Route path="/history" element={<ScanHistory />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="/schedules" element={<Schedules />} />
          <Route path="/alerts" element={<WebhookAlerts />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Layout>
    </BrowserRouter>
  );
}
