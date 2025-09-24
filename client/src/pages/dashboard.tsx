import { useState } from "react";
import { Upload, Moon, Sun } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useTheme } from "@/components/theme-provider";
import { MetricsGrid } from "@/components/metrics-grid";
import { ThreatChart } from "@/components/threat-chart";
import { DetectionTable } from "@/components/detection-table";
import { UploadModal } from "@/components/upload-modal";
import { useQuery } from "@tanstack/react-query";
import { DetectionResults } from "@shared/schema";

export default function Dashboard() {
  const { theme, setTheme } = useTheme();
  const [isUploadModalOpen, setIsUploadModalOpen] = useState(false);
  const [detections, setDetections] = useState<DetectionResults>([]);

  // Health check query
  const { data: healthData } = useQuery({
    queryKey: ['/api/health'],
    refetchInterval: 30000, // Check health every 30 seconds
    queryFn: () => fetch('/api/health').then(res => res.json())
  });

  const handleDetectionResults = (results: DetectionResults) => {
    setDetections(results);
    setIsUploadModalOpen(false);
  };

  return (
    <div className="min-h-screen bg-background">
      {/* Header */}
      <header className="bg-card border-b border-border shadow-sm">
        <div className="px-6 py-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center space-x-4">
              {/* Logo */}
              <div className="flex items-center space-x-3">
                <div className="w-8 h-8 bg-primary rounded-lg flex items-center justify-center">
                  <svg className="w-5 h-5 text-primary-foreground" fill="currentColor" viewBox="0 0 20 20">
                    <path fillRule="evenodd" d="M2.166 4.999A11.954 11.954 0 0010 1.944 11.954 11.954 0 0017.834 5c.11.65.166 1.32.166 2.001 0 5.225-3.34 9.67-8 11.317C5.34 16.67 2 12.225 2 7c0-.682.057-1.35.166-2.001zm11.541 3.708a1 1 0 00-1.414-1.414L9 10.586 7.707 9.293a1 1 0 00-1.414 1.414l2 2a1 1 0 001.414 0l4-4z" clipRule="evenodd"/>
                  </svg>
                </div>
                <h1 className="text-xl font-semibold text-foreground">ThreatGuard</h1>
              </div>
              
              {/* Navigation */}
              <nav className="hidden md:flex items-center space-x-6 ml-8">
                <a href="#" className="text-primary font-medium border-b-2 border-primary pb-1">Dashboard</a>
                <a href="#" className="text-muted-foreground hover:text-foreground transition-colors">Analytics</a>
                <a href="#" className="text-muted-foreground hover:text-foreground transition-colors">Settings</a>
              </nav>
            </div>
            
            <div className="flex items-center space-x-4">
              {/* Upload Button */}
              <Button
                onClick={() => setIsUploadModalOpen(true)}
                className="bg-primary text-primary-foreground hover:bg-primary/90"
                data-testid="button-upload-csv"
              >
                <Upload className="w-4 h-4 mr-2" />
                Upload CSV
              </Button>
              
              {/* Theme Toggle */}
              <Button
                variant="ghost"
                size="icon"
                onClick={() => setTheme(theme === "light" ? "dark" : "light")}
                className="bg-muted hover:bg-accent"
                data-testid="button-theme-toggle"
              >
                <Sun className="h-4 w-4 rotate-0 scale-100 transition-all dark:-rotate-90 dark:scale-0" />
                <Moon className="absolute h-4 w-4 rotate-90 scale-0 transition-all dark:rotate-0 dark:scale-100" />
                <span className="sr-only">Toggle theme</span>
              </Button>

              {/* ML Status Indicator */}
              {healthData && 'ml_enabled' in healthData && (
                <div className="flex items-center space-x-2 px-3 py-1 rounded-full bg-muted text-sm">
                  <div className={`w-2 h-2 rounded-full ${healthData.ml_enabled ? 'bg-green-500' : 'bg-amber-500'}`}></div>
                  <span className="text-muted-foreground">
                    {healthData.ml_enabled ? 'ML Enabled' : 'Rule-based Only'}
                  </span>
                </div>
              )}
            </div>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="px-6 py-6">
        {/* Metrics Grid */}
        <MetricsGrid detections={detections} />
        
        {/* Content Grid */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-8">
          {/* Threat Chart */}
          <ThreatChart detections={detections} />
          
          {/* Recent Alerts */}
          <div className="bg-card p-6 rounded-lg border border-border shadow-sm">
            <h2 className="text-lg font-semibold text-foreground mb-4">Recent Alerts</h2>
            
            <div className="space-y-4">
              {detections.filter(d => d.risk_score >= 70).slice(0, 3).map((detection, index) => (
                <div key={index} className="flex items-start space-x-3 p-3 bg-destructive/5 border border-destructive/20 rounded-lg">
                  <div className="w-2 h-2 bg-destructive rounded-full mt-2"></div>
                  <div className="flex-1">
                    <p className="text-sm font-medium text-foreground">
                      {detection.rule_flags.includes('brute-force') ? 'Brute Force Attack' :
                       detection.rule_flags.includes('unusual-ip') ? 'Unusual Login Location' :
                       detection.rule_flags.includes('suspicious-user') ? 'Suspicious User Activity' :
                       'Security Alert'}
                    </p>
                    <p className="text-xs text-muted-foreground">
                      {detection.rule_flags.includes('brute-force') ? `IP ${detection.ip} - Multiple failed attempts` :
                       detection.rule_flags.includes('unusual-ip') ? `User: ${detection.user} from unknown IP` :
                       detection.rule_flags.includes('suspicious-user') ? `${detection.user} attempted login` :
                       `Risk Score: ${detection.risk_score}`}
                    </p>
                    <p className="text-xs text-muted-foreground mt-1">{detection.time}</p>
                  </div>
                </div>
              ))}
              
              {detections.length === 0 && (
                <div className="text-center py-8 text-muted-foreground">
                  <p>No alerts yet. Upload a CSV file to start threat detection.</p>
                </div>
              )}
            </div>
            
            {detections.length > 3 && (
              <button className="w-full mt-4 text-sm text-primary hover:text-primary/80 font-medium transition-colors">
                View All Alerts
              </button>
            )}
          </div>
        </div>
        
        {/* Detection Results Table */}
        <DetectionTable detections={detections} />
      </main>

      {/* Upload Modal */}
      <UploadModal
        isOpen={isUploadModalOpen}
        onClose={() => setIsUploadModalOpen(false)}
        onResults={handleDetectionResults}
      />
    </div>
  );
}
