// Guards Node2Shell (CVE-2026-111497): no Lambda may use an EOL Node runtime (nodejs20.x and older
// never receive the Brotli fix). Checks the synthesized stack and the shipped template separately.
// Note: assets/cloudformation.yml is an older generation of the stack than the current CDK source,
// so these are two independent guards, not a parity check.
import * as fs from 'fs';
import * as path from 'path';
import * as cdk from 'aws-cdk-lib';
import { Template } from 'aws-cdk-lib/assertions';
import { QBusinessCodeAnalysisStack } from '../lib/q-business-code-analysis-stack';

// Allowlist: any nodejs* runtime must be a patched one, so old/odd identifiers (nodejs8.10, quoted values) fail closed.
const isUnpatchedNode = (rt: string) => rt.startsWith('nodejs') && !/^nodejs(22|24|26)\.x$/.test(rt);
const isPlainRuntime = (rt: unknown): rt is string => typeof rt === 'string' && /^[a-z][a-z0-9.]*$/.test(rt);

// Every `Runtime:` key line in a YAML template, with inline comments and quotes stripped. A value that is
// not on the same line (e.g. an intrinsic like Fn::FindInMap) comes back as '' so the caller fails on it.
const yamlRuntimes = (text: string) =>
  [...text.matchAll(/^[ \t]*Runtime:[ \t]*(.*)$/gm)].map((m) =>
    m[1].replace(/(^|[ \t]+)#.*$/, '').trim().replace(/["']/g, ''),
  );

const checkYaml = (text: string) => {
  const runtimes = yamlRuntimes(text);
  expect(runtimes.length).toBeGreaterThan(0);
  expect(runtimes.filter((rt) => !isPlainRuntime(rt))).toEqual([]);
  expect(runtimes.filter(isUnpatchedNode)).toEqual([]);
};

test('YAML scan catches runtimes with inline comments or non-literal values', () => {
  expect(yamlRuntimes('      Runtime: nodejs18.x # legacy helper\n')).toEqual(['nodejs18.x']);
  expect(() => checkYaml('      Runtime: nodejs18.x # legacy helper\n')).toThrow();
  expect(() => checkYaml('      Runtime:\n        Fn::FindInMap:\n')).toThrow();
});

test('shipped assets/cloudformation.yml has no EOL Node runtimes', () => {
  checkYaml(fs.readFileSync(path.join(__dirname, '../../assets/cloudformation.yml'), 'utf8'));
});

// Expand a Runtime that is an Fn::FindInMap into every value the mapping can yield, so env-agnostic
// stacks (where CDK may pick the runtime per region) are checked in every region.
const runtimeValues = (rt: unknown, mappings: Record<string, any>): unknown[] => {
  const fim = (rt as any)?.['Fn::FindInMap'];
  if (Array.isArray(fim) && typeof fim[0] === 'string' && typeof fim[2] === 'string' && mappings[fim[0]]) {
    return Object.values(mappings[fim[0]]).map((row: any) => row?.[fim[2]]);
  }
  return [rt];
};

// Load the production cdk.json context so feature flags (e.g. restrictDefaultSecurityGroup) match `cdk synth`.
const cdkContext = JSON.parse(fs.readFileSync(path.join(__dirname, '../cdk.json'), 'utf8')).context;

test.each([
  ['env-agnostic (as bin/cdk.ts)', {}],
  ['region-pinned', { env: { account: '111122223333', region: 'us-east-1' } }],
])('synthesized stack has no EOL Node runtimes: %s', (_name, props) => {
  const app = new cdk.App({ context: cdkContext });
  const stack = new QBusinessCodeAnalysisStack(app, 'TestStack', props);
  const template = Template.fromStack(stack);
  // The VpcRestrictDefaultSG helper only exists with the production context; make sure it is covered.
  expect(Object.keys(template.findResources('Custom::VpcRestrictDefaultSG')).length).toBeGreaterThan(0);
  const mappings = template.toJSON().Mappings ?? {};
  const fns = Object.values(template.findResources('AWS::Lambda::Function'));
  expect(fns.length).toBeGreaterThan(0);
  const runtimes = fns.flatMap((fn) => runtimeValues((fn as any).Properties.Runtime, mappings));
  expect(runtimes.filter((rt) => !isPlainRuntime(rt))).toEqual([]);
  expect((runtimes as string[]).filter(isUnpatchedNode)).toEqual([]);
});
