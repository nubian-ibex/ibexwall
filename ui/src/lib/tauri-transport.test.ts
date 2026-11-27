import { describe, expect, it, vi } from 'vitest';
import { TauriTransport } from './tauri-transport';

const invoke = vi.fn(async () => ({ findings: [], failed: [] }));
vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => invoke(...(args as [])),
}));

describe('TauriTransport', () => {
  it('asks for the checks of one plugin when one is named', async () => {
    const transport = new TauriTransport();
    await transport.runChecks('net.dns');
    expect(invoke).toHaveBeenLastCalledWith('run_checks', { plugin: 'net.dns' });
    await transport.runChecks();
    expect(invoke).toHaveBeenLastCalledWith('run_checks', { plugin: null });
  });
});
