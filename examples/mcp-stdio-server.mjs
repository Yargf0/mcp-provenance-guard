#!/usr/bin/env node
import { createMcpStdioServer } from '../src/index.mjs';

try {
  await createMcpStdioServer().start();
} catch (error) {
  if (error.code !== 'EPIPE') {
    console.error('MCP stdio server failed:', error.message);
    process.exitCode = 1;
  }
}
