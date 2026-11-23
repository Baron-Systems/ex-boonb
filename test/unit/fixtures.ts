import { ServerInput } from '../../src/core/model/server';

export const validInput = (over: Partial<ServerInput> = {}): ServerInput => ({
  name: 'Production VPS',
  host: '203.0.113.10',
  port: 22,
  username: 'baron',
  identityFile: '~/.ssh/id_ed25519',
  useAgent: true,
  environment: 'production',
  testTarget: false,
  tags: ['eu'],
  ...over,
});
