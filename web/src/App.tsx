import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AppProvider } from "./context/AppContext";
import { Layout } from "./components/Layout";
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
import { VerifyPage } from "./pages/VerifyPage";
import { DevelopersPage } from "./pages/DevelopersPage";
import { OAuthAuthorizePage } from "./pages/OAuthAuthorizePage";

export const App: React.FC = () => {
  return (
    <BrowserRouter>
      <AppProvider>
        <Layout>
          <Routes>
            <Route path="/" element={<HomePage />} />
            <Route path="/blocks" element={<BlocksPage />} />
            <Route path="/block/:heightOrHash" element={<BlockDetailPage />} />
            <Route path="/txs" element={<TxsPage />} />
            <Route path="/tx/:hash" element={<TxDetailPage />} />
            <Route path="/contracts" element={<ContractsDirectoryPage />} />
            <Route path="/tokens" element={<ContractsDirectoryPage />} />
            <Route path="/contract/:addr" element={<ContractDetailPage />} />
            <Route path="/address/:addr" element={<ContractDetailPage />} />
            <Route path="/tag/:hex" element={<TagActivityPage />} />
            <Route path="/validators" element={<ValidatorsPage />} />
            <Route path="/supply" element={<SupplyPage />} />
            <Route path="/verify" element={<VerifyPage />} />
            <Route path="/developers" element={<DevelopersPage />} />
            <Route path="/api" element={<DevelopersPage />} />
            <Route path="/oauth/authorize" element={<OAuthAuthorizePage />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Layout>
      </AppProvider>
    </BrowserRouter>
  );
};

export default App;
