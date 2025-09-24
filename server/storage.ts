// This storage interface is not used in the threat detection system
// The main backend is Flask-based for threat detection functionality
// Express server only serves the React frontend

export interface IStorage {
  // Placeholder interface - not used in current implementation
}

export class MemStorage implements IStorage {
  constructor() {
    // Empty implementation - not used in threat detection system
  }
}

export const storage = new MemStorage();
