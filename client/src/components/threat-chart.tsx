import { useMemo } from "react";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { DetectionResults } from "@shared/schema";

interface ThreatChartProps {
  detections: DetectionResults;
}

export function ThreatChart({ detections }: ThreatChartProps) {
  // Group detections by hour for chart display
  const chartData = useMemo(() => {
    if (detections.length === 0) return [];

    // Group by hour
    const hourlyData = detections.reduce((acc, detection) => {
      const hour = new Date(detection.time).getHours();
      if (!acc[hour]) {
        acc[hour] = { total: 0, threats: 0 };
      }
      acc[hour].total += 1;
      if (detection.risk_score >= 50) {
        acc[hour].threats += 1;
      }
      return acc;
    }, {} as Record<number, { total: number; threats: number }>);

    // Convert to array format for chart
    return Array.from({ length: 24 }, (_, hour) => ({
      hour,
      total: hourlyData[hour]?.total || 0,
      threats: hourlyData[hour]?.threats || 0,
    }));
  }, [detections]);

  const maxValue = Math.max(...chartData.map(d => d.total), 1);

  return (
    <Card className="lg:col-span-2 shadow-sm">
      <CardHeader>
        <div className="flex items-center justify-between">
          <CardTitle>Threat Activity</CardTitle>
          <Select defaultValue="24h">
            <SelectTrigger className="w-32">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="24h">Last 24 hours</SelectItem>
              <SelectItem value="7d">Last 7 days</SelectItem>
              <SelectItem value="30d">Last 30 days</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </CardHeader>
      
      <CardContent>
        {detections.length === 0 ? (
          <div className="h-64 flex items-center justify-center text-muted-foreground">
            <div className="text-center">
              <p className="text-lg font-medium mb-2">No threat data</p>
              <p>Upload a CSV file to visualize security events.</p>
            </div>
          </div>
        ) : (
          <div className="h-64 relative">
            <svg className="w-full h-full" viewBox="0 0 800 240" data-testid="chart-threat-activity">
              <defs>
                <linearGradient id="chartGradient" x1="0%" y1="0%" x2="0%" y2="100%">
                  <stop offset="0%" className="stop-color-primary" style={{stopOpacity: 0.3}} />
                  <stop offset="100%" className="stop-color-primary" style={{stopOpacity: 0.05}} />
                </linearGradient>
                <linearGradient id="threatGradient" x1="0%" y1="0%" x2="0%" y2="100%">
                  <stop offset="0%" className="stop-color-destructive" style={{stopOpacity: 0.3}} />
                  <stop offset="100%" className="stop-color-destructive" style={{stopOpacity: 0.05}} />
                </linearGradient>
              </defs>
              
              {/* Grid lines */}
              <g stroke="currentColor" className="text-border" strokeWidth="1" opacity="0.2">
                {Array.from({ length: 5 }, (_, i) => (
                  <line key={i} x1="0" y1={40 + i * 40} x2="800" y2={40 + i * 40} />
                ))}
              </g>
              
              {/* Total events area */}
              <path
                d={`M 0 200 ${chartData.map((d, i) => 
                  `L ${(i * 800) / 23} ${200 - (d.total / maxValue) * 160}`
                ).join(' ')} L 800 200 Z`}
                fill="url(#chartGradient)"
                stroke="currentColor"
                className="text-primary"
                strokeWidth="2"
              />
              
              {/* Threat events area */}
              <path
                d={`M 0 200 ${chartData.map((d, i) => 
                  `L ${(i * 800) / 23} ${200 - (d.threats / maxValue) * 160}`
                ).join(' ')} L 800 200 Z`}
                fill="url(#threatGradient)"
                stroke="currentColor"
                className="text-destructive"
                strokeWidth="2"
              />
              
              {/* Data points */}
              {chartData.map((d, i) => (
                <g key={i}>
                  <circle
                    cx={(i * 800) / 23}
                    cy={200 - (d.total / maxValue) * 160}
                    r="3"
                    fill="currentColor"
                    className="text-primary"
                  />
                  {d.threats > 0 && (
                    <circle
                      cx={(i * 800) / 23}
                      cy={200 - (d.threats / maxValue) * 160}
                      r="3"
                      fill="currentColor"
                      className="text-destructive"
                    />
                  )}
                </g>
              ))}
            </svg>
            
            {/* Chart labels */}
            <div className="absolute bottom-0 left-0 right-0 flex justify-between text-xs text-muted-foreground px-2">
              <span>00:00</span>
              <span>04:00</span>
              <span>08:00</span>
              <span>12:00</span>
              <span>16:00</span>
              <span>20:00</span>
              <span>24:00</span>
            </div>

            {/* Legend */}
            <div className="absolute top-0 right-0 flex items-center space-x-4 text-xs">
              <div className="flex items-center space-x-1">
                <div className="w-3 h-3 bg-primary rounded-full"></div>
                <span className="text-muted-foreground">Total Events</span>
              </div>
              <div className="flex items-center space-x-1">
                <div className="w-3 h-3 bg-destructive rounded-full"></div>
                <span className="text-muted-foreground">Threats</span>
              </div>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
