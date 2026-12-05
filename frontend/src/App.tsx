import React, { useCallback, useEffect, useState } from 'react';
import { AnimatePresence, MotionConfig, motion } from 'framer-motion';
import { analyzeFile, fetchHealth } from './api/client';
import { AnimatedBackground } from './components/AnimatedBackground';
import { CustomCursor } from './components/CustomCursor';
import { EvidenceExplorerView } from './components/EvidenceExplorerView';
import { LandingPage } from './components/LandingPage';
import { MalwareView } from './components/MalwareView';
import { MetadataView } from './components/MetadataView';
import { OverviewView } from './components/OverviewView';
import { ReportsView } from './components/ReportsView';
import { SignaturesView } from './components/SignaturesView';
import { TimestampsView } from './components/TimestampsView';
import { UploadPanel } from './components/UploadPanel';
import { WorkspaceLayout } from './components/WorkspaceLayout';
import type {
  AnalyzeResponse,
  HealthResponse,
  SessionHistoryItem,
  WorkspaceTab,
} from './types/forensics';
import { PAGE_TRANSITION } from './utils/motion';

export const App: React.FC = () => {
  const [screen, setScreen] = useState<'landing' | 'workspace'>('landing');
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('upload');
  const [health, setHealth] = useState<HealthResponse | null>(null);

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [uploadPhase, setUploadPhase] = useState<'idle' | 'uploading' | 'processing'>('idle');
  const [uploadProgress, setUploadProgress] = useState<{ loaded: number; total: number } | null>(
    null
  );
  const [apiError, setApiError] = useState<string | null>(null);

  const [currentResult, setCurrentResult] = useState<AnalyzeResponse | null>(null);
  const [sessionHistory, setSessionHistory] = useState<SessionHistoryItem[]>([]);

  const loadHealth = useCallback(async () => {
    try {
      const h = await fetchHealth();
      setHealth(h);
    } catch {
      setHealth(null);
    }
  }, []);

  useEffect(() => {
    void loadHealth();
  }, [loadHealth]);

  const handleRunAnalysis = async () => {
    if (!selectedFile || isAnalyzing) return;

    setApiError(null);
    setIsAnalyzing(true);
    setUploadPhase('uploading');
    setUploadProgress({ loaded: 0, total: selectedFile.size });

    try {
      const response = await analyzeFile(
        selectedFile,
        (loaded, total) => setUploadProgress({ loaded, total }),
        () => setUploadPhase('processing')
      );

      setCurrentResult(response);
      setSessionHistory((prev) => [
        {
          report_id: response.report_id,
          analyzed_at: response.analyzed_at,
          data: response,
        },
        ...prev.slice(0, 14),
      ]);
      setActiveTab('overview');
    } catch (err) {
      setApiError(
        err instanceof Error
          ? err.message
          : 'An unexpected error occurred during analysis.'
      );
    } finally {
      setIsAnalyzing(false);
      setUploadPhase('idle');
      setUploadProgress(null);
    }
  };

  const handleSelectHistoryItem = (item: SessionHistoryItem) => {
    setCurrentResult(item.data);
    setActiveTab('overview');
  };

  return (
    <MotionConfig reducedMotion="user">
      <div className="relative min-h-screen bg-[#F0EFEA] text-[#303030]">
        <AnimatedBackground
          variant={screen}
          routeKey={screen === 'landing' ? 'landing' : activeTab}
        />
        <CustomCursor />

        <div className="relative z-10">
          <AnimatePresence mode="wait">
            {screen === 'landing' ? (
              <motion.div key="landing-screen" {...PAGE_TRANSITION}>
                <LandingPage
                  health={health}
                  onEnterWorkspace={() => {
                    setScreen('workspace');
                    void loadHealth();
                  }}
                />
              </motion.div>
            ) : (
              <motion.div key="workspace-screen" {...PAGE_TRANSITION}>
                <WorkspaceLayout
                  activeTab={activeTab}
                  onSelectTab={setActiveTab}
                  onBackToLanding={() => setScreen('landing')}
                  health={health}
                  onRefreshHealth={() => void loadHealth()}
                  currentResult={currentResult}
                  sessionHistory={sessionHistory}
                  onSelectHistoryItem={handleSelectHistoryItem}
                >
                  <AnimatePresence mode="wait">
                    <motion.div key={activeTab} {...PAGE_TRANSITION}>
                      {activeTab === 'upload' && (
                        <UploadPanel
                          health={health}
                          selectedFile={selectedFile}
                          onSelectFile={(f) => {
                            setSelectedFile(f);
                            setApiError(null);
                          }}
                          onRunAnalysis={() => void handleRunAnalysis()}
                          isAnalyzing={isAnalyzing}
                          uploadPhase={uploadPhase}
                          uploadProgress={uploadProgress}
                          apiError={apiError}
                          lastResult={currentResult}
                          onOpenOverview={() => setActiveTab('overview')}
                        />
                      )}

                      {activeTab === 'overview' && currentResult && (
                        <OverviewView
                          data={currentResult}
                          onNavigateTab={setActiveTab}
                        />
                      )}

                      {activeTab === 'evidence' && currentResult && (
                        <EvidenceExplorerView data={currentResult} />
                      )}

                      {activeTab === 'metadata' && currentResult && (
                        <MetadataView data={currentResult} />
                      )}

                      {activeTab === 'timestamps' && currentResult && (
                        <TimestampsView data={currentResult} />
                      )}

                      {activeTab === 'signatures' && currentResult && (
                        <SignaturesView data={currentResult} />
                      )}

                      {activeTab === 'malware' && currentResult && (
                        <MalwareView data={currentResult} />
                      )}

                      {activeTab === 'reports' && currentResult && (
                        <ReportsView data={currentResult} />
                      )}
                    </motion.div>
                  </AnimatePresence>
                </WorkspaceLayout>
              </motion.div>
            )}
          </AnimatePresence>
        </div>
      </div>
    </MotionConfig>
  );
};

export default App;
