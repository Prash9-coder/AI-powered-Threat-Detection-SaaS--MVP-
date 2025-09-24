import type { Express } from "express";
import { createServer, type Server } from "http";

export async function registerRoutes(app: Express): Promise<Server> {
  // API routes are handled by Flask backend
  // This Express server only serves the React frontend
  
  // Health check for Express server
  app.get('/api/express-health', (req, res) => {
    res.json({ 
      status: 'healthy', 
      service: 'express-frontend',
      timestamp: new Date().toISOString() 
    });
  });

  const httpServer = createServer(app);
  return httpServer;
}
