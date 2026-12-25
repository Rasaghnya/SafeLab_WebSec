import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { Loader2 } from 'lucide-react';
import { useAuth } from './context/AuthContext.tsx';
import { Layout } from './components/Layout.tsx';
import { LoginPage } from './pages/LoginPage.tsx';
import { Dashboard } from './pages/Dashboard.tsx';
import { NewScan } from './pages/NewScan.tsx';
import { ScanResults } from './pages/ScanResults.tsx';
import { FindingDetails } from './pages/FindingDetails.tsx';
import { ScanHistory } from './pages/ScanHistory.tsx';
import { Reports } from './pages/Reports.tsx';
import { Schedules } from './pages/Schedules.tsx';
import { WebhookAlerts } from './pages/WebhookAlerts.tsx';

export default function App() {
  const { user, authReady } = useAuth();

  if (!authReady) {
    return (
      <div className="min-h-screen bg-[#0b1120] text-slate-300 flex items-center justify-center gap-2.5 text-sm">
        <Loader2 className="w-4 h-4 text-sky-400 animate-spin" aria-hidden="true" />
        <span>Verifying session...</span>
      </div>
    );
  }

  if (!user) {
    return <LoginPage />;
  }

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
