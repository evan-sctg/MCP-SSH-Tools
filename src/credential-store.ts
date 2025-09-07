import * as fs from 'fs/promises';
import * as path from 'path';
import * as crypto from 'crypto';
import { SSHCredential } from './types.js';

export class CredentialStore {
  private credentials: Map<string, SSHCredential> = new Map();
  private credentialsPath: string;
  private encryptionKey: Buffer;
  private isInitialized = false;

  constructor() {
    const homeDir = process.env.HOME || process.env.USERPROFILE || '';
    this.credentialsPath = path.join(homeDir, '.ssh-tools', 'credentials.enc');
    
    const password = this.getPassword();
    this.encryptionKey = this.deriveKey(password);
  }

  private getPassword(): string {
    const envPassword = process.env.SSH_TOOLS_PASSWORD;
    if (envPassword) {
      return envPassword;
    }
    
    const machineId = process.env.COMPUTERNAME || process.env.HOSTNAME || 'default';
    return `ssh_tools_${machineId}_${process.platform}`;
  }

  private deriveKey(password: string): Buffer {
    const salt = 'ssh_tools_credentials_v1';
    return crypto.pbkdf2Sync(password, salt, 100000, 32, 'sha256');
  }

  private encrypt(text: string): string {
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv('aes-256-cbc', this.encryptionKey, iv);
    let encrypted = cipher.update(text, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    return iv.toString('hex') + ':' + encrypted;
  }

  private decrypt(encryptedText: string): string {
    const parts = encryptedText.split(':');
    const iv = Buffer.from(parts[0], 'hex');
    const encrypted = parts[1];
    const decipher = crypto.createDecipheriv('aes-256-cbc', this.encryptionKey, iv);
    let decrypted = decipher.update(encrypted, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
  }

  async initialize(): Promise<void> {
    if (this.isInitialized) return;

    try {
      await fs.access(this.credentialsPath);
      
      const encryptedData = await fs.readFile(this.credentialsPath, 'utf8');
      const decryptedData = this.decrypt(encryptedData);
      const credentials = JSON.parse(decryptedData);
      
      for (const cred of credentials) {
        if (cred.password) {
          cred.password = this.decrypt(cred.password);
        }
        if (cred.privateKey) {
          cred.privateKey = this.decrypt(cred.privateKey);
        }
        if (cred.passphrase) {
          cred.passphrase = this.decrypt(cred.passphrase);
        }
        
        this.credentials.set(cred.id, cred);
      }
      
      this.isInitialized = true;
    } catch (error: any) {
      if (error.code === 'ENOENT') {
        await fs.mkdir(path.dirname(this.credentialsPath), { recursive: true });
        this.isInitialized = true;
      } else {
        console.error('Failed to load credentials:', error.message);
        this.isInitialized = true;
      }
    }
  }

  private async save(): Promise<void> {
    const credentialsArray = Array.from(this.credentials.values()).map(cred => {
      const savedCred = { ...cred };
      
      if (savedCred.password) {
        savedCred.password = this.encrypt(savedCred.password);
      }
      if (savedCred.privateKey) {
        savedCred.privateKey = this.encrypt(savedCred.privateKey);
      }
      if (savedCred.passphrase) {
        savedCred.passphrase = this.encrypt(savedCred.passphrase);
      }
      
      return savedCred;
    });
    
    const encryptedData = this.encrypt(JSON.stringify(credentialsArray));
    await fs.mkdir(path.dirname(this.credentialsPath), { recursive: true });
    await fs.writeFile(this.credentialsPath, encryptedData, 'utf8');
  }

  async addCredential(credential: Omit<SSHCredential, 'id'>): Promise<SSHCredential> {
    await this.initialize();
    
    const id = crypto.randomBytes(16).toString('hex');
    const newCredential: SSHCredential = {
      id,
      ...credential
    };
    
    this.credentials.set(id, newCredential);
    await this.save();
    
    return newCredential;
  }

  async updateCredential(id: string, updates: Partial<SSHCredential>): Promise<SSHCredential | null> {
    await this.initialize();
    
    const existing = this.credentials.get(id);
    if (!existing) {
      return null;
    }
    
    const updated = { ...existing, ...updates, id };
    this.credentials.set(id, updated);
    await this.save();
    
    return updated;
  }

  async deleteCredential(id: string): Promise<boolean> {
    await this.initialize();
    
    const deleted = this.credentials.delete(id);
    if (deleted) {
      await this.save();
    }
    
    return deleted;
  }

  async listCredentials(): Promise<SSHCredential[]> {
    await this.initialize();
    
    return Array.from(this.credentials.values()).map(cred => ({
      id: cred.id,
      name: cred.name,
      host: cred.host,
      port: cred.port,
      username: cred.username,
      authType: cred.authType,
      lastUsed: cred.lastUsed,
      metadata: cred.metadata,
    }));
  }

  async getCredential(id: string): Promise<SSHCredential | null> {
    await this.initialize();
    return this.credentials.get(id) || null;
  }

  async getCredentialByName(name: string): Promise<SSHCredential | null> {
    await this.initialize();
    
    const normalizedName = name.toLowerCase().trim();
    
    for (const cred of this.credentials.values()) {
      if (cred.name.toLowerCase().trim() === normalizedName) {
        return cred;
      }
    }
    
    return null;
  }

  async updateLastUsed(id: string): Promise<void> {
    const cred = this.credentials.get(id);
    if (cred) {
      cred.lastUsed = new Date();
      await this.save();
    }
  }
}