import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import {
  BrowserRouter,
  Navigate,
  Route,
  Routes,
} from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import { AppShell } from "./components/layout/AppShell";
import { Onboarding } from "./components/Onboarding";
import { OrgProvider, useOrg } from "./context/OrgContext";
import { ThemeProvider } from "./context/ThemeContext";
import { OverviewPage } from "./pages/OverviewPage";
import { AssetsPage } from "./pages/AssetsPage";
import { GraphPage } from "./pages/GraphPage";
import { FindingsPage } from "./pages/FindingsPage";
import { MonitoringPage } from "./pages/MonitoringPage";
import { ScansPage } from "./pages/ScansPage";
import { SourcesPage } from "./pages/SourcesPage";
import { ReportsPage } from "./pages/ReportsPage";
import { AIPage } from "./pages/AIPage";
import { SettingsPage } from "./pages/SettingsPage";
import "./index.css";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 15_000,
      retry: 1,
      refetchOnWindowFocus: false,
    },
    mutations: { retry: 0 },
  },
});

function EntryRoute() {
  const { orgId, orgs, isLoading } = useOrg();
  if (isLoading) {
    return <div className="min-h-screen grid place-items-center text-sm text-[var(--text-muted)]">Loading AEGIS…</div>;
  }
  if (!orgs.length) return <Onboarding />;
  return <Navigate to={"/orgs/" + (orgId ?? orgs[0].id) + "/overview"} replace />;
}

function AppRoutes() {
  return (
    <Routes>
      <Route path="/" element={<EntryRoute />} />
      <Route path="/orgs/:orgId" element={<AppShell />}>
        <Route index element={<Navigate to="overview" replace />} />
        <Route path="overview" element={<OverviewPage />} />
        <Route path="assets" element={<AssetsPage />} />
        <Route path="assets/:assetId" element={<AssetsPage />} />
        <Route path="graph" element={<GraphPage />} />
        <Route path="findings" element={<FindingsPage />} />
        <Route path="findings/:findingId" element={<FindingsPage />} />
        <Route path="monitoring" element={<MonitoringPage />} />
        <Route path="scans" element={<ScansPage />} />
        <Route path="sources" element={<SourcesPage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="ai" element={<AIPage />} />
        <Route path="settings" element={<SettingsPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

function App() {
  return (
    <StrictMode>
      <QueryClientProvider client={queryClient}>
        <BrowserRouter>
          <ThemeProvider>
            <OrgProvider>
              <AppRoutes />
            </OrgProvider>
          </ThemeProvider>
        </BrowserRouter>
      </QueryClientProvider>
    </StrictMode>
  );
}

const root = document.getElementById("root");
if (!root) throw new Error("Missing #root element");
createRoot(root).render(<App />);
