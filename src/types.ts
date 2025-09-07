export interface SSHCredential {
  id: string;
  name: string;
  host: string;
  port?: number;
  username: string;
  authType: 'password' | 'privateKey' | 'both';
  password?: string;
  privateKey?: string;
  passphrase?: string;
  lastUsed?: Date;
  metadata?: Record<string, any>;
}

export interface SSHTunnel {
  id: string;
  host: string;
  localPort: number;
  remoteHost: string;
  remotePort: number;
  status: 'active' | 'closed';
}