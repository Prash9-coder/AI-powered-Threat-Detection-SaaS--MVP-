import { useMemo } from "react";
import { AlertTriangle, Zap, Shield, CheckCircle } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { DetectionResults } from "@shared/schema";

interface MetricsGridProps {
  detections: DetectionResults;
}

export function MetricsGrid({ detections }: MetricsGridProps) {
  const metrics = useMemo(() => {
    if (detections.length === 0) {
      return {
        totalThreats: 0,
        highRiskEvents: 0,
        blockedIPs: 0,
        successRate: 0,
      };
    }

    const totalThreats = detections.filter(d => d.risk_score >= 30).length;
    const highRiskEvents = detections.filter(d => d.risk_score >= 70).length;
    const uniqueIPs = new Set(detections.filter(d => d.risk_score >= 70).map(d => d.ip));
    const blockedIPs = uniqueIPs.size;
    const successfulLogins = detections.filter(d => d.status === 'success').length;
    const successRate = detections.length > 0 ? (successfulLogins / detections.length) * 100 : 0;

    return {
      totalThreats,
      highRiskEvents,
      blockedIPs,
      successRate,
    };
  }, [detections]);

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 mb-8">
      {/* Total Threats */}
      <Card className="shadow-sm">
        <CardContent className="p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm font-medium text-muted-foreground">Total Threats</p>
              <p className="text-3xl font-bold text-foreground" data-testid="metric-total-threats">
                {metrics.totalThreats}
              </p>
            </div>
            <div className="w-12 h-12 bg-destructive/10 rounded-lg flex items-center justify-center">
              <AlertTriangle className="w-6 h-6 text-destructive" />
            </div>
          </div>
          <div className="flex items-center mt-2">
            <span className="text-sm text-muted-foreground">
              Risk score ≥ 30
            </span>
          </div>
        </CardContent>
      </Card>

      {/* High Risk Events */}
      <Card className="shadow-sm">
        <CardContent className="p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm font-medium text-muted-foreground">High Risk Events</p>
              <p className="text-3xl font-bold text-foreground" data-testid="metric-high-risk-events">
                {metrics.highRiskEvents}
              </p>
            </div>
            <div className="w-12 h-12 bg-amber-500/10 rounded-lg flex items-center justify-center">
              <Zap className="w-6 h-6 text-amber-500" />
            </div>
          </div>
          <div className="flex items-center mt-2">
            <span className="text-sm text-muted-foreground">
              Risk score ≥ 70
            </span>
          </div>
        </CardContent>
      </Card>

      {/* Blocked IPs */}
      <Card className="shadow-sm">
        <CardContent className="p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm font-medium text-muted-foreground">Suspicious IPs</p>
              <p className="text-3xl font-bold text-foreground" data-testid="metric-blocked-ips">
                {metrics.blockedIPs}
              </p>
            </div>
            <div className="w-12 h-12 bg-primary/10 rounded-lg flex items-center justify-center">
              <Shield className="w-6 h-6 text-primary" />
            </div>
          </div>
          <div className="flex items-center mt-2">
            <span className="text-sm text-muted-foreground">
              Unique IPs flagged
            </span>
          </div>
        </CardContent>
      </Card>

      {/* Success Rate */}
      <Card className="shadow-sm">
        <CardContent className="p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm font-medium text-muted-foreground">Success Rate</p>
              <p className="text-3xl font-bold text-foreground" data-testid="metric-success-rate">
                {metrics.successRate.toFixed(1)}%
              </p>
            </div>
            <div className="w-12 h-12 bg-green-500/10 rounded-lg flex items-center justify-center">
              <CheckCircle className="w-6 h-6 text-green-500" />
            </div>
          </div>
          <div className="flex items-center mt-2">
            <span className="text-sm text-muted-foreground">
              Successful logins
            </span>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
