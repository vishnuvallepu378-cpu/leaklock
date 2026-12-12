import type { ParsedAnalyticalQuery } from './queryParser.ts';
import type { RelatedQueryComparison, SimilarityAnalysisResult } from './querySimilarity.ts';

export type RiskLevel = 'Low' | 'Medium' | 'High' | 'Critical';

export interface LeakageAssessment {
  allowed: boolean;
  blockReason: string | null;
  similarityScore: number;
  riskScore: number;
  riskLevel: RiskLevel;
  recommendedAction: string;
  relatedQueries: RelatedQueryComparison[];
  alert: {
    alertType: string;
    severity: RiskLevel;
    description: string;
    recommendedAction: string;
  } | null;
}

export function assessLeakageRisk(params: {
  parsed: ParsedAnalyticalQuery;
  cohortSize: number;
  epsilonCost: number;
  remainingEpsilon: number;
  similarity: SimilarityAnalysisResult;
}): LeakageAssessment {
  const { cohortSize, epsilonCost, remainingEpsilon, similarity } = params;

  if (cohortSize === 0) {
    return {
      allowed: false,
      blockReason: 'Zero-record cohort matches these predicates. Empty cohorts cannot be queried.',
      similarityScore: similarity.maxSimilarityScore,
      riskScore: 45,
      riskLevel: 'Medium',
      recommendedAction: 'Broaden filter predicates to match an active group of at least 5 records.',
      relatedQueries: similarity.relatedQueries,
      alert: null,
    };
  }

  if (cohortSize < 5) {
    return {
      allowed: false,
      blockReason: `Small-cohort k-anonymity block: matching cohort has ${cohortSize} record(s), below minimum threshold k = 5.`,
      similarityScore: similarity.maxSimilarityScore,
      riskScore: 88,
      riskLevel: 'Critical',
      recommendedAction: 'Remove narrow role or subgroup filters so the cohort contains at least 5 employees.',
      relatedQueries: similarity.relatedQueries,
      alert: {
        alertType: 'SMALL_COHORT_PROBE',
        severity: 'Critical',
        description: `Blocked narrow aggregate targeting ${cohortSize} record(s) (k < 5 threshold).`,
        recommendedAction: 'Broaden query filters to enforce k-anonymity.',
      },
    };
  }

  if (similarity.differencingDetected) {
    return {
      allowed: false,
      blockReason: similarity.differencingReason || 'Cumulative differencing leakage attack detected across repeated queries.',
      similarityScore: Math.max(similarity.maxSimilarityScore, 0.85),
      riskScore: 92,
      riskLevel: 'Critical',
      recommendedAction: 'Query blocked to prevent exact subgroup inference via partition subtraction.',
      relatedQueries: similarity.relatedQueries,
      alert: {
        alertType: 'CUMULATIVE_DIFFERENCING_ATTACK',
        severity: 'Critical',
        description: similarity.differencingReason || 'Complementary partition differencing detected.',
        recommendedAction: 'Review analyst query sequence for complementary inference attempts.',
      },
    };
  }

  if (similarity.exactRepeatDetected) {
    return {
      allowed: false,
      blockReason: 'Repeated identical aggregate query blocked to prevent noise-averaging variance reduction.',
      similarityScore: 1.0,
      riskScore: 82,
      riskLevel: 'High',
      recommendedAction: 'Use your previously issued DP result from Query History instead of re-querying the same cohort.',
      relatedQueries: similarity.relatedQueries,
      alert: {
        alertType: 'REPEATED_AVERAGING_PROBE',
        severity: 'High',
        description: 'Blocked repeated execution of an identical aggregate signature.',
        recommendedAction: 'Inspect repeated identical query attempts.',
      },
    };
  }

  if (remainingEpsilon + 1e-9 < epsilonCost) {
    return {
      allowed: false,
      blockReason: `Insufficient remaining privacy budget (${remainingEpsilon.toFixed(2)} ε available, ${epsilonCost.toFixed(2)} ε required).`,
      similarityScore: similarity.maxSimilarityScore,
      riskScore: 76,
      riskLevel: 'High',
      recommendedAction: 'Request an Administrator privacy budget increase or use a smaller epsilon per query.',
      relatedQueries: similarity.relatedQueries,
      alert: {
        alertType: 'PRIVACY_BUDGET_EXHAUSTED',
        severity: 'High',
        description: `Query blocked because remaining budget (${remainingEpsilon.toFixed(2)} ε) is below requested cost (${epsilonCost.toFixed(2)} ε).`,
        recommendedAction: 'Wait for budget review by an Administrator.',
      },
    };
  }

  const cohortPenalty = cohortSize < 12 ? 22 : cohortSize < 25 ? 10 : 3;
  const simPenalty = Math.round(similarity.maxSimilarityScore * 38);
  const epsPenalty = Math.round(epsilonCost * 18);
  const riskScore = Math.min(72, Math.max(8, cohortPenalty + simPenalty + epsPenalty));
  const riskLevel: RiskLevel = riskScore >= 60 ? 'High' : riskScore >= 35 ? 'Medium' : 'Low';

  return {
    allowed: true,
    blockReason: null,
    similarityScore: similarity.maxSimilarityScore,
    riskScore,
    riskLevel,
    recommendedAction:
      riskLevel === 'Low'
        ? 'Safe execution within calibrated Laplace privacy budget.'
        : 'Monitor cumulative cohort overlap on subsequent queries.',
    relatedQueries: similarity.relatedQueries,
    alert: null,
  };
}
