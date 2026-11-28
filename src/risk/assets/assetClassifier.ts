// src/risk/assets/assetClassifier.ts
// Evidence-based asset criticality classification (max 7 points).
// Unknown assets remain explicitly marked unknown rather than silently treated as low.

import { Finding } from '../../core/findings/finding';
import { AssetCategory, AssetClassification, AssetRule } from '../types';

const MAX_ASSET_POINTS = 7;

const DEFAULT_PATH_RULES: Array<{ re: RegExp; category: AssetCategory; points: number; label: string }> = [
  { re: /(?:^|\/)(?:tests?|__tests__|__mocks__|fixtures?|spec)(?:\/|$)|\.(?:test|spec)\.[jt]sx?$/i, category: 'test-fixture', points: 1, label: 'Located in test/fixture path' },
  { re: /(?:^|\/)(?:auth|login|oauth|session|jwt|sso|rbac|acl)(?:\/|\.|$)/i, category: 'authentication', points: 7, label: 'Authentication/session module path' },
  { re: /(?:^|\/)(?:pay|payment|billing|checkout|stripe|invoice)(?:\/|\.|$)/i, category: 'payment', points: 7, label: 'Payment/billing module path' },
  { re: /(?:^|\/)(?:admin|backoffice|superuser|manage)(?:\/|\.|$)/i, category: 'administration', points: 6, label: 'Administration module path' },
  { re: /(?:^|\/)(?:db|database|prisma|sequelize|mongoose|migrations?|models?)(?:\/|\.|$)/i, category: 'database', points: 6, label: 'Database/model module path' },
  { re: /(?:^|\/)(?:api|routes?|controllers?|endpoints?|handlers?|pages\/api|app\/api)(?:\/|\.|$)/i, category: 'api', points: 5, label: 'API/route handler path' },
  { re: /(?:^|\/)(?:\.env(?:\.|$)|dockerfile|docker-compose|\.github\/|infra|k8s|terraform)/i, category: 'infrastructure', points: 6, label: 'Infrastructure/environment config file' },
  { re: /(?:^|\/)(?:users?|profile|account|customer|pii)(?:\/|\.|$)/i, category: 'user-data', points: 5, label: 'User-data handling path' },
];

export function classifyAsset(
  finding: Finding,
  customRules: readonly AssetRule[] = []
): AssetClassification {
  const filePosix = finding.location.file.replace(/\\/g, '/');

  for (const rule of customRules) {
    if (filePosix.toLowerCase().includes(rule.pattern.toLowerCase())) {
      const pts = Math.min(MAX_ASSET_POINTS, Math.max(0, rule.criticalityPoints ?? 5));
      return {
        category: rule.category,
        points: pts,
        maxPoints: MAX_ASSET_POINTS,
        evidence: [`Matched configured asset rule "${rule.pattern}" -> ${rule.category}`],
        isUnknown: rule.category === 'unknown',
      };
    }
  }

  for (const r of DEFAULT_PATH_RULES) {
    if (r.re.test(filePosix)) {
      return {
        category: r.category,
        points: r.points,
        maxPoints: MAX_ASSET_POINTS,
        evidence: [`${r.label} (${filePosix})`],
        isUnknown: false,
      };
    }
  }

  if (finding.metadata?.isTestFixture === true) {
    return {
      category: 'test-fixture',
      points: 1,
      maxPoints: MAX_ASSET_POINTS,
      evidence: ['Marked as test fixture in finding metadata'],
      isUnknown: false,
    };
  }

  if (finding.scanner === 'dependencies') {
    return {
      category: 'infrastructure',
      points: 4,
      maxPoints: MAX_ASSET_POINTS,
      evidence: [`Dependency manifest/lockfile (${filePosix})`],
      isUnknown: false,
    };
  }

  // Explicitly mark unknown asset criticality instead of assuming low
  return {
    category: 'unknown',
    points: 3,
    maxPoints: MAX_ASSET_POINTS,
    evidence: [`No specific asset classification indicator found for ${filePosix}`],
    isUnknown: true,
  };
}
