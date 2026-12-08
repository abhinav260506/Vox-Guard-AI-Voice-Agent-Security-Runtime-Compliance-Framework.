import type { ComponentType } from 'react';
import { Route, Routes } from 'react-router-dom';
import { AppShell } from './components/AppShell';
import { NAV_ITEMS, type NavKey } from './navigation';
import * as P from './pages/pages';
import { PlaygroundPage } from './pages/Playground';

// Typed as a Record, so the build fails if any page lacks a component.
const PAGES: Record<NavKey, ComponentType> = {
  overview: P.OverviewPage,
  playground: PlaygroundPage,
  live: P.LiveMonitoringPage,
  threats: P.ThreatIntelligencePage,
  injection: P.PromptInjectionPage,
  privacy: P.PrivacyViolationsPage,
  policies: P.PolicyManagementPage,
  incidents: P.IncidentManagementPage,
  audit: P.AuditLogsPage,
  config: P.SystemConfigurationPage,
};

export default function App() {
  return (
    <Routes>
      <Route element={<AppShell />}>
        {NAV_ITEMS.map((item) => {
          const Page = PAGES[item.key];
          return <Route key={item.key} path={item.path} element={<Page />} />;
        })}
        <Route path="*" element={<P.NotFoundPage />} />
      </Route>
    </Routes>
  );
}
