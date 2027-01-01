import React, { useEffect } from "react";
import { BrowserRouter, Navigate, Outlet, Route, Routes, useLocation, useParams } from "react-router-dom";
import {
  enforceAuthRouteIsolation,
  shouldForceAuthRouteReload,
} from "./analytics/posthog";
import { AppProvider, useApp } from "./context/AppContext";
import { Layout } from "./components/Layout";
import { chainIdFromSlug, netPath as buildNetPath } from "./api/networks";
import { HomePage } from "./pages/HomePage";
import { BlocksPage } from "./pages/BlocksPage";
import { BlockDetailPage } from "./pages/BlockDetailPage";
import { TxsPage } from "./pages/TxsPage";
import { TxDetailPage } from "./pages/TxDetailPage";
import { ContractsDirectoryPage } from "./pages/ContractsDirectoryPage";
import { ContractDetailPage } from "./pages/ContractDetailPage";
import { TagActivityPage } from "./pages/TagActivityPage";
import { ValidatorsPage } from "./pages/ValidatorsPage";
import { SupplyPage } from "./pages/SupplyPage";
import { LiquidityPoolPage } from "./pages/LiquidityPoolPage";
import { BugBountyPage } from "./pages/BugBountyPage";
import { AuthorityRegistryPage } from "./pages/AuthorityRegistryPage";
import { VerifyPage } from "./pages/VerifyPage";
import { DevelopersPage } from "./pages/DevelopersPage";
import { OAuthAuthorizePage } from "./pages/OAuthAuthorizePage";

const NetworkScopedOutlet: React.FC = () => {
  const { net } = useParams<{ net: string }>();
  const { chainId } = useApp();
  if (chainIdFromSlug(net) === null) {
    return <Navigate to={buildNetPath(chainId, "/")} replace />;
  }
  return <Outlet />;
};

const LegacyNetworkRedirect: React.FC = () => {
  const { chainId } = useApp();
  const location = useLocation();
  const target = `${buildNetPath(chainId, location.pathname)}${location.search}${location.hash}`;
  return <Navigate to={target} replace />;
};

export const RouteReplayGuard: React.FC<{ children?: React.ReactNode }> = ({ children }) => {
  const location = useLocation();
  const needsHardReload = shouldForceAuthRouteReload(location.pathname);

  useEffect(() => {
    enforceAuthRouteIsolation(location.pathname);
  }, [location.pathname, location.search, location.hash]);

  // [M-1]: Never mount auth/developer routes inside a PUBLIC_CSP document; render null while reloading.
  if (needsHardReload) {
    return null;
  }

  return <>{children}</>;
};

export const App: React.FC = () => {
  return (
    <BrowserRouter>
      <RouteReplayGuard>
        <AppProvider>
          <Layout>
            <Routes>
            {/* Unprefixed root & auth/developer utility routes */}
            <Route path="/" element={<HomePage />} />
            <Route path="/developers" element={<DevelopersPage />} />
            <Route path="/api" element={<DevelopersPage />} />
            <Route path="/oauth/authorize" element={<OAuthAuthorizePage />} />

            {/* Network-prefixed canonical routes (/mainnet/... and /testnet-maranaia/...) */}
            <Route path="/:net" element={<NetworkScopedOutlet />}>
              <Route index element={<HomePage />} />
              <Route path="blocks" element={<BlocksPage />} />
              <Route path="block/:heightOrHash" element={<BlockDetailPage />} />
              <Route path="txs" element={<TxsPage />} />
              <Route path="tx/:hash" element={<TxDetailPage />} />
              <Route path="contracts" element={<ContractsDirectoryPage />} />
              <Route path="tokens" element={<ContractsDirectoryPage />} />
              <Route path="contract/:addr" element={<ContractDetailPage />} />
              <Route path="address/:addr" element={<ContractDetailPage />} />
              <Route path="tag/:hex" element={<TagActivityPage />} />
              <Route path="validators" element={<ValidatorsPage />} />
              <Route path="supply" element={<SupplyPage />} />
              <Route path="liquidity-pool" element={<LiquidityPoolPage />} />
              <Route path="bug-bounty" element={<BugBountyPage />} />
              <Route path="authority-registry" element={<AuthorityRegistryPage />} />
              <Route path="verify" element={<VerifyPage />} />
              <Route path="developers" element={<DevelopersPage />} />
              <Route path="api" element={<DevelopersPage />} />
            </Route>

            {/* Backwards-compatible legacy unprefixed deep links -> redirect preserving query + #hash */}
            <Route path="/blocks" element={<LegacyNetworkRedirect />} />
            <Route path="/block/:heightOrHash" element={<LegacyNetworkRedirect />} />
            <Route path="/txs" element={<LegacyNetworkRedirect />} />
            <Route path="/tx/:hash" element={<LegacyNetworkRedirect />} />
            <Route path="/contracts" element={<LegacyNetworkRedirect />} />
            <Route path="/tokens" element={<LegacyNetworkRedirect />} />
            <Route path="/contract/:addr" element={<LegacyNetworkRedirect />} />
            <Route path="/address/:addr" element={<LegacyNetworkRedirect />} />
            <Route path="/tag/:hex" element={<LegacyNetworkRedirect />} />
            <Route path="/validators" element={<LegacyNetworkRedirect />} />
            <Route path="/supply" element={<LegacyNetworkRedirect />} />
            <Route path="/liquidity-pool" element={<LegacyNetworkRedirect />} />
            <Route path="/bug-bounty" element={<LegacyNetworkRedirect />} />
            <Route path="/authority-registry" element={<LegacyNetworkRedirect />} />
            <Route path="/verify" element={<LegacyNetworkRedirect />} />

            <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </Layout>
        </AppProvider>
      </RouteReplayGuard>
    </BrowserRouter>
  );
};

export default App;
