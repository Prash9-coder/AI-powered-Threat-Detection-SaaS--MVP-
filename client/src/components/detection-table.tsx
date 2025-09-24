import { useState, useMemo } from "react";
import { ChevronLeft, ChevronRight, Search, Filter } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { DetectionResults } from "@shared/schema";

interface DetectionTableProps {
  detections: DetectionResults;
}

const ITEMS_PER_PAGE = 10;

function getRiskLevel(score: number): { label: string; className: string } {
  if (score >= 70) return { label: 'High', className: 'bg-destructive/10 text-destructive border-destructive/20' };
  if (score >= 40) return { label: 'Medium', className: 'bg-amber-500/10 text-amber-500 border-amber-500/20' };
  return { label: 'Low', className: 'bg-green-500/10 text-green-500 border-green-500/20' };
}

function getRuleFlagColor(flag: string): string {
  switch (flag) {
    case 'brute-force':
    case 'burst':
      return 'bg-destructive/10 text-destructive';
    case 'unusual-ip':
      return 'bg-amber-500/10 text-amber-500';
    case 'suspicious-user':
      return 'bg-primary/10 text-primary';
    case 'ml-anomaly':
      return 'bg-purple-500/10 text-purple-500';
    default:
      return 'bg-muted text-muted-foreground';
  }
}

export function DetectionTable({ detections }: DetectionTableProps) {
  const [currentPage, setCurrentPage] = useState(1);
  const [searchTerm, setSearchTerm] = useState("");
  const [riskFilter, setRiskFilter] = useState<string>("all");

  // Filter and search logic
  const filteredDetections = useMemo(() => {
    return detections.filter(detection => {
      // Search filter
      const searchMatch = 
        detection.user.toLowerCase().includes(searchTerm.toLowerCase()) ||
        detection.ip.includes(searchTerm) ||
        detection.rule_flags.some(flag => flag.toLowerCase().includes(searchTerm.toLowerCase()));

      // Risk filter
      let riskMatch = true;
      if (riskFilter !== "all") {
        const { label } = getRiskLevel(detection.risk_score);
        riskMatch = label.toLowerCase() === riskFilter.toLowerCase();
      }

      return searchMatch && riskMatch;
    });
  }, [detections, searchTerm, riskFilter]);

  // Pagination logic
  const totalPages = Math.ceil(filteredDetections.length / ITEMS_PER_PAGE);
  const startIndex = (currentPage - 1) * ITEMS_PER_PAGE;
  const endIndex = startIndex + ITEMS_PER_PAGE;
  const currentDetections = filteredDetections.slice(startIndex, endIndex);

  // Reset to first page when filters change
  useMemo(() => {
    setCurrentPage(1);
  }, [searchTerm, riskFilter]);

  return (
    <Card className="shadow-sm">
      <CardHeader>
        <div className="flex items-center justify-between">
          <CardTitle>Detection Results</CardTitle>
          <div className="flex items-center space-x-3">
            {/* Risk Filter */}
            <Select value={riskFilter} onValueChange={setRiskFilter}>
              <SelectTrigger className="w-40" data-testid="select-risk-filter">
                <Filter className="w-4 h-4 mr-2" />
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Risks</SelectItem>
                <SelectItem value="high">High Risk</SelectItem>
                <SelectItem value="medium">Medium Risk</SelectItem>
                <SelectItem value="low">Low Risk</SelectItem>
              </SelectContent>
            </Select>

            {/* Search Input */}
            <div className="relative">
              <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 w-4 h-4 text-muted-foreground" />
              <Input
                placeholder="Search..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="w-48 pl-9"
                data-testid="input-search"
              />
            </div>
          </div>
        </div>
      </CardHeader>

      <CardContent className="p-0">
        {currentDetections.length === 0 ? (
          <div className="text-center py-12 text-muted-foreground">
            {detections.length === 0 ? (
              <div>
                <p className="text-lg font-medium mb-2">No detection data</p>
                <p>Upload a CSV file to start analyzing security events.</p>
              </div>
            ) : (
              <div>
                <p className="text-lg font-medium mb-2">No matching results</p>
                <p>Try adjusting your search or filter criteria.</p>
              </div>
            )}
          </div>
        ) : (
          <>
            {/* Table */}
            <div className="overflow-x-auto">
              <table className="w-full" data-testid="table-detections">
                <thead>
                  <tr className="border-b border-border bg-muted/30">
                    <th className="text-left py-3 px-6 text-sm font-medium text-muted-foreground">Time</th>
                    <th className="text-left py-3 px-6 text-sm font-medium text-muted-foreground">User</th>
                    <th className="text-left py-3 px-6 text-sm font-medium text-muted-foreground">IP Address</th>
                    <th className="text-left py-3 px-6 text-sm font-medium text-muted-foreground">Status</th>
                    <th className="text-left py-3 px-6 text-sm font-medium text-muted-foreground">Rule Flags</th>
                    <th className="text-left py-3 px-6 text-sm font-medium text-muted-foreground">Risk Score</th>
                  </tr>
                </thead>
                <tbody>
                  {currentDetections.map((detection, index) => {
                    const { label: riskLabel, className: riskClassName } = getRiskLevel(detection.risk_score);
                    
                    return (
                      <tr
                        key={`${detection.time}-${detection.ip}-${index}`}
                        className="border-b border-border hover:bg-muted/20 transition-colors"
                        data-testid={`row-detection-${index}`}
                      >
                        <td className="py-4 px-6 text-sm text-foreground font-mono">
                          {detection.time}
                        </td>
                        <td className="py-4 px-6 text-sm text-foreground max-w-48 truncate">
                          {detection.user}
                        </td>
                        <td className="py-4 px-6 text-sm font-mono text-foreground">
                          {detection.ip}
                        </td>
                        <td className="py-4 px-6">
                          <Badge
                            variant={detection.status === 'success' ? 'secondary' : 'destructive'}
                            className={detection.status === 'success' ? 'bg-green-100 text-green-800 border-green-200' : ''}
                          >
                            {detection.status.charAt(0).toUpperCase() + detection.status.slice(1)}
                          </Badge>
                        </td>
                        <td className="py-4 px-6">
                          <div className="flex flex-wrap gap-1">
                            {detection.rule_flags.length > 0 ? (
                              detection.rule_flags.map((flag, flagIndex) => (
                                <Badge
                                  key={flagIndex}
                                  variant="outline"
                                  className={`text-xs ${getRuleFlagColor(flag)}`}
                                >
                                  {flag}
                                </Badge>
                              ))
                            ) : (
                              <span className="text-xs text-muted-foreground">No flags</span>
                            )}
                          </div>
                        </td>
                        <td className="py-4 px-6">
                          <div className="flex items-center">
                            <Badge
                              variant="outline"
                              className={`w-12 h-8 flex items-center justify-center font-bold text-xs rounded-full ${riskClassName}`}
                            >
                              {detection.risk_score}
                            </Badge>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Pagination */}
            <div className="px-6 py-4 border-t border-border">
              <div className="flex items-center justify-between">
                <div className="text-sm text-muted-foreground">
                  Showing{' '}
                  <span className="font-medium">{Math.min(startIndex + 1, filteredDetections.length)}</span> to{' '}
                  <span className="font-medium">{Math.min(endIndex, filteredDetections.length)}</span> of{' '}
                  <span className="font-medium">{filteredDetections.length}</span> results
                </div>
                
                <div className="flex items-center space-x-2">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => setCurrentPage(Math.max(1, currentPage - 1))}
                    disabled={currentPage <= 1}
                    data-testid="button-previous-page"
                  >
                    <ChevronLeft className="h-4 w-4" />
                    Previous
                  </Button>
                  
                  <div className="flex items-center space-x-1">
                    {Array.from({ length: Math.min(5, totalPages) }, (_, i) => {
                      const page = i + 1;
                      if (totalPages <= 5) {
                        return (
                          <Button
                            key={page}
                            variant={page === currentPage ? "default" : "outline"}
                            size="sm"
                            onClick={() => setCurrentPage(page)}
                            className="w-8"
                          >
                            {page}
                          </Button>
                        );
                      }
                      
                      // Complex pagination logic for many pages
                      let pageToShow = page;
                      if (currentPage > 3) {
                        pageToShow = currentPage - 2 + i;
                        if (pageToShow > totalPages) {
                          pageToShow = totalPages - 4 + i;
                        }
                      }
                      
                      if (pageToShow <= totalPages) {
                        return (
                          <Button
                            key={pageToShow}
                            variant={pageToShow === currentPage ? "default" : "outline"}
                            size="sm"
                            onClick={() => setCurrentPage(pageToShow)}
                            className="w-8"
                          >
                            {pageToShow}
                          </Button>
                        );
                      }
                      return null;
                    })}
                    
                    {totalPages > 5 && currentPage < totalPages - 2 && (
                      <>
                        <span className="px-2 text-sm text-muted-foreground">...</span>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => setCurrentPage(totalPages)}
                          className="w-8"
                        >
                          {totalPages}
                        </Button>
                      </>
                    )}
                  </div>
                  
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => setCurrentPage(Math.min(totalPages, currentPage + 1))}
                    disabled={currentPage >= totalPages}
                    data-testid="button-next-page"
                  >
                    Next
                    <ChevronRight className="h-4 w-4" />
                  </Button>
                </div>
              </div>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
