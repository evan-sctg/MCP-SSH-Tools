#!/usr/bin/env node
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ErrorCode, ListToolsRequestSchema, McpError, } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { CredentialStore } from './credential-store.js';
import { SSHManager } from './ssh-manager.js';
const AddCredentialSchema = z.object({
    name: z.string(),
    host: z.string(),
    username: z.string(),
    port: z.number().optional(),
    authType: z.enum(['password', 'privateKey', 'both']),
    password: z.string().optional(),
    privateKey: z.string().optional(),
    passphrase: z.string().optional(),
});
const UpdateCredentialSchema = z.object({
    id: z.string(),
    name: z.string().optional(),
    host: z.string().optional(),
    username: z.string().optional(),
    port: z.number().optional(),
    authType: z.enum(['password', 'privateKey', 'both']).optional(),
    password: z.string().optional(),
    privateKey: z.string().optional(),
    passphrase: z.string().optional(),
});
const ExecuteCommandSchema = z.object({
    credential: z.string(),
    command: z.string(),
});
const FileTransferSchema = z.object({
    credential: z.string(),
    localPath: z.string(),
    remotePath: z.string(),
});
const TunnelSchema = z.object({
    credential: z.string(),
    localPort: z.number(),
    remoteHost: z.string().default('localhost'),
    remotePort: z.number(),
});
class SSHToolsServer {
    server;
    credentialStore;
    sshManager;
    constructor() {
        this.server = new Server({
            name: 'ssh-tools',
            version: '1.0.0',
        }, {
            capabilities: {
                tools: {},
                resources: {},
            },
        });
        this.credentialStore = new CredentialStore();
        this.sshManager = new SSHManager(this.credentialStore);
        this.setupHandlers();
        this.server.onerror = (error) => console.error('[MCP Error]', error);
        process.on('SIGINT', async () => {
            await this.sshManager.disconnectAll();
            process.exit(0);
        });
    }
    setupHandlers() {
        this.server.setRequestHandler(ListToolsRequestSchema, async () => ({
            tools: [
                {
                    name: 'ssh_list_credentials',
                    description: 'List all stored SSH credentials',
                    inputSchema: {
                        type: 'object',
                        properties: {},
                    },
                },
                {
                    name: 'ssh_add_credential',
                    description: 'Add a new SSH credential',
                    inputSchema: {
                        type: 'object',
                        properties: {
                            name: { type: 'string', description: 'Unique name for this credential' },
                            host: { type: 'string', description: 'SSH host address' },
                            username: { type: 'string', description: 'SSH username' },
                            port: { type: 'number', description: 'SSH port (default: 22)' },
                            authType: {
                                type: 'string',
                                enum: ['password', 'privateKey', 'both'],
                                description: 'Authentication type'
                            },
                            password: { type: 'string', description: 'SSH password (for password auth)' },
                            privateKey: { type: 'string', description: 'Private key content (for key auth)' },
                            passphrase: { type: 'string', description: 'Private key passphrase (if encrypted)' },
                        },
                        required: ['name', 'host', 'username', 'authType'],
                    },
                },
                {
                    name: 'ssh_update_credential',
                    description: 'Update an existing SSH credential',
                    inputSchema: {
                        type: 'object',
                        properties: {
                            id: { type: 'string', description: 'Credential ID to update' },
                            name: { type: 'string', description: 'New name' },
                            host: { type: 'string', description: 'New host' },
                            username: { type: 'string', description: 'New username' },
                            port: { type: 'number', description: 'New port' },
                            authType: {
                                type: 'string',
                                enum: ['password', 'privateKey', 'both'],
                                description: 'New authentication type'
                            },
                            password: { type: 'string', description: 'New password' },
                            privateKey: { type: 'string', description: 'New private key' },
                            passphrase: { type: 'string', description: 'New passphrase' },
                        },
                        required: ['id'],
                    },
                },
                {
                    name: 'ssh_delete_credential',
                    description: 'Delete an SSH credential',
                    inputSchema: {
                        type: 'object',
                        properties: {
                            id: { type: 'string', description: 'Credential ID to delete' },
                        },
                        required: ['id'],
                    },
                },
                {
                    name: 'ssh_execute',
                    description: 'Execute a command on a remote host via SSH',
                    inputSchema: {
                        type: 'object',
                        properties: {
                            credential: { type: 'string', description: 'Credential name or ID' },
                            command: { type: 'string', description: 'Command to execute' },
                        },
                        required: ['credential', 'command'],
                    },
                },
                {
                    name: 'ssh_upload',
                    description: 'Upload a file to a remote host via SSH',
                    inputSchema: {
                        type: 'object',
                        properties: {
                            credential: { type: 'string', description: 'Credential name or ID' },
                            localPath: { type: 'string', description: 'Local file path' },
                            remotePath: { type: 'string', description: 'Remote destination path' },
                        },
                        required: ['credential', 'localPath', 'remotePath'],
                    },
                },
                {
                    name: 'ssh_download',
                    description: 'Download a file from a remote host via SSH',
                    inputSchema: {
                        type: 'object',
                        properties: {
                            credential: { type: 'string', description: 'Credential name or ID' },
                            remotePath: { type: 'string', description: 'Remote file path' },
                            localPath: { type: 'string', description: 'Local destination path' },
                        },
                        required: ['credential', 'remotePath', 'localPath'],
                    },
                },
                {
                    name: 'ssh_tunnel_create',
                    description: 'Create an SSH tunnel for port forwarding',
                    inputSchema: {
                        type: 'object',
                        properties: {
                            credential: { type: 'string', description: 'Credential name or ID' },
                            localPort: { type: 'number', description: 'Local port to bind' },
                            remoteHost: { type: 'string', description: 'Remote host (default: localhost)' },
                            remotePort: { type: 'number', description: 'Remote port to forward to' },
                        },
                        required: ['credential', 'localPort', 'remotePort'],
                    },
                },
                {
                    name: 'ssh_tunnel_list',
                    description: 'List all active SSH tunnels',
                    inputSchema: {
                        type: 'object',
                        properties: {},
                    },
                },
                {
                    name: 'ssh_tunnel_close',
                    description: 'Close an SSH tunnel',
                    inputSchema: {
                        type: 'object',
                        properties: {
                            tunnelId: { type: 'string', description: 'Tunnel ID to close' },
                        },
                        required: ['tunnelId'],
                    },
                },
            ],
        }));
        this.server.setRequestHandler(CallToolRequestSchema, async (request) => {
            try {
                const { name, arguments: args } = request.params;
                switch (name) {
                    case 'ssh_list_credentials': {
                        const credentials = await this.credentialStore.listCredentials();
                        return {
                            content: [
                                {
                                    type: 'text',
                                    text: JSON.stringify(credentials, null, 2),
                                },
                            ],
                        };
                    }
                    case 'ssh_add_credential': {
                        const validated = AddCredentialSchema.parse(args);
                        const credential = await this.credentialStore.addCredential(validated);
                        return {
                            content: [
                                {
                                    type: 'text',
                                    text: `Credential added successfully. ID: ${credential.id}`,
                                },
                            ],
                        };
                    }
                    case 'ssh_update_credential': {
                        const validated = UpdateCredentialSchema.parse(args);
                        const { id, ...updates } = validated;
                        const credential = await this.credentialStore.updateCredential(id, updates);
                        if (!credential) {
                            throw new McpError(ErrorCode.InvalidRequest, `Credential not found: ${id}`);
                        }
                        return {
                            content: [
                                {
                                    type: 'text',
                                    text: `Credential updated successfully`,
                                },
                            ],
                        };
                    }
                    case 'ssh_delete_credential': {
                        const { id } = z.object({ id: z.string() }).parse(args);
                        const deleted = await this.credentialStore.deleteCredential(id);
                        if (!deleted) {
                            throw new McpError(ErrorCode.InvalidRequest, `Credential not found: ${id}`);
                        }
                        return {
                            content: [
                                {
                                    type: 'text',
                                    text: `Credential deleted successfully`,
                                },
                            ],
                        };
                    }
                    case 'ssh_execute': {
                        const validated = ExecuteCommandSchema.parse(args);
                        const result = await this.sshManager.execute(validated.credential, validated.command);
                        return {
                            content: [
                                {
                                    type: 'text',
                                    text: JSON.stringify(result, null, 2),
                                },
                            ],
                        };
                    }
                    case 'ssh_upload': {
                        const validated = FileTransferSchema.parse(args);
                        await this.sshManager.upload(validated.credential, validated.localPath, validated.remotePath);
                        return {
                            content: [
                                {
                                    type: 'text',
                                    text: `File uploaded successfully`,
                                },
                            ],
                        };
                    }
                    case 'ssh_download': {
                        const validated = FileTransferSchema.parse(args);
                        await this.sshManager.download(validated.credential, validated.remotePath, validated.localPath);
                        return {
                            content: [
                                {
                                    type: 'text',
                                    text: `File downloaded successfully`,
                                },
                            ],
                        };
                    }
                    case 'ssh_tunnel_create': {
                        const validated = TunnelSchema.parse(args);
                        const tunnelId = await this.sshManager.createTunnel(validated.credential, validated.localPort, validated.remoteHost, validated.remotePort);
                        return {
                            content: [
                                {
                                    type: 'text',
                                    text: `Tunnel created. ID: ${tunnelId}`,
                                },
                            ],
                        };
                    }
                    case 'ssh_tunnel_list': {
                        const tunnels = this.sshManager.listTunnels();
                        return {
                            content: [
                                {
                                    type: 'text',
                                    text: JSON.stringify(tunnels, null, 2),
                                },
                            ],
                        };
                    }
                    case 'ssh_tunnel_close': {
                        const { tunnelId } = z.object({ tunnelId: z.string() }).parse(args);
                        const closed = await this.sshManager.closeTunnel(tunnelId);
                        if (!closed) {
                            throw new McpError(ErrorCode.InvalidRequest, `Tunnel not found: ${tunnelId}`);
                        }
                        return {
                            content: [
                                {
                                    type: 'text',
                                    text: `Tunnel closed successfully`,
                                },
                            ],
                        };
                    }
                    default:
                        throw new McpError(ErrorCode.MethodNotFound, `Unknown tool: ${name}`);
                }
            }
            catch (error) {
                if (error instanceof z.ZodError) {
                    throw new McpError(ErrorCode.InvalidParams, `Invalid parameters: ${error.errors.map(e => `${e.path.join('.')}: ${e.message}`).join(', ')}`);
                }
                throw error;
            }
        });
    }
    async run() {
        const transport = new StdioServerTransport();
        await this.server.connect(transport);
        console.error('SSH Tools MCP Server started');
    }
}
const server = new SSHToolsServer();
server.run().catch(console.error);
