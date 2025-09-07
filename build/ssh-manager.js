import { Client } from 'ssh2';
import * as fs from 'fs/promises';
import * as path from 'path';
export class SSHManager {
    connections = new Map();
    tunnels = new Map();
    credentialStore;
    constructor(credentialStore) {
        this.credentialStore = credentialStore;
    }
    async getConnection(credentialNameOrId) {
        let credential = await this.credentialStore.getCredentialByName(credentialNameOrId);
        if (!credential) {
            credential = await this.credentialStore.getCredential(credentialNameOrId);
        }
        if (!credential) {
            throw new Error(`Credential not found: ${credentialNameOrId}`);
        }
        const connectionKey = credential.id;
        let client = this.connections.get(connectionKey);
        if (client) {
            await this.credentialStore.updateLastUsed(credential.id);
            return client;
        }
        client = new Client();
        return new Promise((resolve, reject) => {
            const config = {
                host: credential.host,
                port: credential.port || 22,
                username: credential.username,
            };
            if (credential.authType === 'password' || credential.authType === 'both') {
                config.password = credential.password;
            }
            if (credential.authType === 'privateKey' || credential.authType === 'both') {
                config.privateKey = credential.privateKey;
                if (credential.passphrase) {
                    config.passphrase = credential.passphrase;
                }
            }
            client.on('ready', () => {
                this.connections.set(connectionKey, client);
                this.credentialStore.updateLastUsed(credential.id);
                resolve(client);
            });
            client.on('error', (err) => {
                this.connections.delete(connectionKey);
                reject(err);
            });
            client.on('close', () => {
                this.connections.delete(connectionKey);
            });
            client.connect(config);
        });
    }
    async execute(credentialNameOrId, command) {
        const client = await this.getConnection(credentialNameOrId);
        return new Promise((resolve, reject) => {
            client.exec(command, (err, stream) => {
                if (err) {
                    reject(err);
                    return;
                }
                let stdout = '';
                let stderr = '';
                let exitCode = 0;
                stream.on('close', (code) => {
                    exitCode = code;
                    resolve({ stdout, stderr, exitCode });
                });
                stream.on('data', (data) => {
                    stdout += data.toString();
                });
                stream.stderr.on('data', (data) => {
                    stderr += data.toString();
                });
            });
        });
    }
    async upload(credentialNameOrId, localPath, remotePath) {
        const client = await this.getConnection(credentialNameOrId);
        return new Promise((resolve, reject) => {
            client.sftp((err, sftp) => {
                if (err) {
                    reject(err);
                    return;
                }
                const uploadFile = async () => {
                    try {
                        const data = await fs.readFile(localPath);
                        sftp.writeFile(remotePath, data, (err) => {
                            if (err) {
                                reject(err);
                            }
                            else {
                                resolve();
                            }
                            sftp.end();
                        });
                    }
                    catch (error) {
                        reject(error);
                        sftp.end();
                    }
                };
                uploadFile();
            });
        });
    }
    async download(credentialNameOrId, remotePath, localPath) {
        const client = await this.getConnection(credentialNameOrId);
        return new Promise((resolve, reject) => {
            client.sftp((err, sftp) => {
                if (err) {
                    reject(err);
                    return;
                }
                sftp.readFile(remotePath, async (err, data) => {
                    if (err) {
                        reject(err);
                        sftp.end();
                        return;
                    }
                    try {
                        await fs.mkdir(path.dirname(localPath), { recursive: true });
                        await fs.writeFile(localPath, data);
                        resolve();
                    }
                    catch (error) {
                        reject(error);
                    }
                    finally {
                        sftp.end();
                    }
                });
            });
        });
    }
    async createTunnel(credentialNameOrId, localPort, remoteHost, remotePort) {
        const client = await this.getConnection(credentialNameOrId);
        const tunnelId = `${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;
        return new Promise((resolve, reject) => {
            const net = require('net');
            const server = net.createServer((localSocket) => {
                client.forwardOut('127.0.0.1', localPort, remoteHost, remotePort, (err, stream) => {
                    if (err) {
                        localSocket.end();
                        return;
                    }
                    localSocket.pipe(stream).pipe(localSocket);
                });
            });
            server.listen(localPort, '127.0.0.1', () => {
                const tunnel = {
                    id: tunnelId,
                    host: credentialNameOrId,
                    localPort,
                    remoteHost,
                    remotePort,
                    status: 'active'
                };
                this.tunnels.set(tunnelId, tunnel);
                resolve(tunnelId);
            });
            server.on('error', reject);
        });
    }
    async closeTunnel(tunnelId) {
        const tunnel = this.tunnels.get(tunnelId);
        if (!tunnel) {
            return false;
        }
        tunnel.status = 'closed';
        this.tunnels.delete(tunnelId);
        return true;
    }
    listTunnels() {
        return Array.from(this.tunnels.values());
    }
    async disconnect(credentialNameOrId) {
        let credential = await this.credentialStore.getCredentialByName(credentialNameOrId);
        if (!credential) {
            credential = await this.credentialStore.getCredential(credentialNameOrId);
        }
        if (!credential) {
            return;
        }
        const client = this.connections.get(credential.id);
        if (client) {
            client.end();
            this.connections.delete(credential.id);
        }
    }
    async disconnectAll() {
        for (const [id, client] of this.connections) {
            client.end();
        }
        this.connections.clear();
    }
}
