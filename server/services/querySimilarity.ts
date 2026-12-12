import type { DatabaseSync } from 'node:sqlite';
import { evaluateCohortAndValues, parseAndValidateAnalyticalQuery, type ParsedAnalyticalQuery } from './queryParser.ts';

export interface RelatedQueryComparison {
  comparedQueryId: number;
  comparedQueryText: string;
  comparedStatus: string;
  comparedCreatedAt: string;
  lexicalSimilarity: number;
  structuralSimilarity: number;
  subsetOverlapScore: number;
  compositeSimilarity: number;
  differencingFlag: boolean;
  isExactRepeat: boolean;
}

export interface SimilarityAnalysisResult {
  maxSimilarityScore: number;
  differencingDetected: boolean;
  differencingReason: string | null;
  exactRepeatDetected: boolean;
  relatedQueries: RelatedQueryComparison[];
}

function tokenizeQuery(text: string): Set<string> {
  return new Set(
    text
      .toLowerCase()
      .replace(/[^a-z0-9_]+/g, ' ')
      .trim()
      .split(/\s+/)
      .filter(Boolean)
  );
}

function jaccardSimilarity(a: Set<string>, b: Set<string>): number {
  if (a.size === 0 && b.size === 0) return 1;
  let intersection = 0;
  for (const item of a) {
    if (b.has(item)) intersection++;
  }
  const union = a.size + b.size - intersection;
  return union === 0 ? 0 : intersection / union;
}

function setOverlapCoefficient(a: Set<number>, b: Set<number>): number {
  if (a.size === 0 || b.size === 0) return 0;
  let intersection = 0;
  for (const id of a) {
    if (b.has(id)) intersection++;
  }
  const minSize = Math.min(a.size, b.size);
  return minSize === 0 ? 0 : intersection / minSize;
}

function setIntersectionCount(a: Set<number>, b: Set<number>): number {
  let intersection = 0;
  for (const id of a) {
    if (b.has(id)) intersection++;
  }
  return intersection;
}

export function analyzeQuerySimilarity(
  db: DatabaseSync,
  userId: number,
  currentQuery: ParsedAnalyticalQuery,
  currentRowIds: number[]
): SimilarityAnalysisResult {
  const priorRows = db
    .prepare(
      `SELECT id, query_text, normalized_signature, operation_type, target_attribute,
              filter_predicate, cohort_size, status, created_at
       FROM queries
       WHERE user_id = ? AND deleted_at IS NULL
       ORDER BY id DESC
       LIMIT 40`
    )
    .all(userId) as Array<{
    id: number;
    query_text: string;
    normalized_signature: string;
    operation_type: string;
    target_attribute: string;
    filter_predicate: string;
    cohort_size: number;
    status: string;
    created_at: string;
  }>;

  const currentTokens = tokenizeQuery(currentQuery.rawText);
  const currentSet = new Set(currentRowIds);
  const currentFilterKeys = Object.keys(currentQuery.filters);

  const comparisons: RelatedQueryComparison[] = [];
  const allowedCohortSets: Array<{ id: number; op: string; attr: string; rowSet: Set<number>; filters: Record<string, string> }> = [];

  let exactRepeatDetected = false;
  let differencingDetected = false;
  let differencingReason: string | null = null;

  for (const prior of priorRows) {
    const priorFilters = JSON.parse(prior.filter_predicate || '{}') as Record<string, string>;
    const priorParsedRes = parseAndValidateAnalyticalQuery(prior.query_text);
    const priorRowIds = priorParsedRes.ok
      ? evaluateCohortAndValues(db, priorParsedRes.parsed).rowIds
      : [];
    const priorSet = new Set(priorRowIds);

    const lexical = jaccardSimilarity(currentTokens, tokenizeQuery(prior.query_text));

    let structural = 0;
    if (prior.operation_type === currentQuery.operation) structural += 0.35;
    if (prior.target_attribute === currentQuery.attribute) structural += 0.35;
    const priorFilterKeys = Object.keys(priorFilters);
    const filterKeyJaccard = jaccardSimilarity(new Set(currentFilterKeys), new Set(priorFilterKeys));
    structural += 0.3 * filterKeyJaccard;

    const subsetOverlap = setOverlapCoefficient(currentSet, priorSet);
    const composite = Number((0.25 * lexical + 0.35 * structural + 0.4 * subsetOverlap).toFixed(4));

    const isExactRepeat =
      prior.status === 'Allowed' && prior.normalized_signature === currentQuery.normalizedSignature;
    if (isExactRepeat) {
      exactRepeatDetected = true;
    }

    let diffFlag = false;
    if (prior.status === 'Allowed' && prior.target_attribute === currentQuery.attribute) {
      const intersection = setIntersectionCount(currentSet, priorSet);
      const isSubset =
        (intersection === currentSet.size && currentSet.size < priorSet.size) ||
        (intersection === priorSet.size && priorSet.size < currentSet.size);
      const sizeDelta = Math.abs(priorSet.size - currentSet.size);

      if (isSubset && sizeDelta > 0 && sizeDelta <= 4) {
        diffFlag = true;
        differencingDetected = true;
        differencingReason = `Subset differencing detected against Query #${prior.id}: cohort delta is only ${sizeDelta} record(s), risking individual attribute reconstruction.`;
      }

      allowedCohortSets.push({
        id: prior.id,
        op: prior.operation_type,
        attr: prior.target_attribute,
        rowSet: priorSet,
        filters: priorFilters,
      });
    }

    comparisons.push({
      comparedQueryId: prior.id,
      comparedQueryText: prior.query_text,
      comparedStatus: prior.status,
      comparedCreatedAt: prior.created_at,
      lexicalSimilarity: Number(lexical.toFixed(4)),
      structuralSimilarity: Number(structural.toFixed(4)),
      subsetOverlapScore: Number(subsetOverlap.toFixed(4)),
      compositeSimilarity: composite,
      differencingFlag: diffFlag,
      isExactRepeat,
    });
  }

  // Complementary partition differencing detection:
  // e.g., prior Allowed queries cover (Parent Cohort) and (Subset A), and current query asks for (Subset B)
  // leaving a tiny or exact complement in the same target attribute.
  if (!differencingDetected && allowedCohortSets.length >= 2) {
    for (let i = 0; i < allowedCohortSets.length && !differencingDetected; i++) {
      for (let j = i + 1; j < allowedCohortSets.length && !differencingDetected; j++) {
        const qA = allowedCohortSets[i];
        const qB = allowedCohortSets[j];
        if (qA.attr !== currentQuery.attribute || qB.attr !== currentQuery.attribute) continue;

        const superset = qA.rowSet.size >= qB.rowSet.size ? qA : qB;
        const partOne = qA.rowSet.size >= qB.rowSet.size ? qB : qA;

        // Check if currentSet + partOne partitions superset (or leaves <= 2 records)
        const partOneInSuper = setIntersectionCount(partOne.rowSet, superset.rowSet) === partOne.rowSet.size;
        const currInSuper = setIntersectionCount(currentSet, superset.rowSet) === currentSet.size;
        const overlapParts = setIntersectionCount(partOne.rowSet, currentSet);

        if (
          partOneInSuper &&
          currInSuper &&
          partOne.rowSet.size < superset.rowSet.size &&
          currentSet.size < superset.rowSet.size &&
          overlapParts === 0
        ) {
          const uncovered = superset.rowSet.size - (partOne.rowSet.size + currentSet.size);
          if (uncovered <= 3) {
            differencingDetected = true;
            differencingReason =
              uncovered === 0
                ? `Complementary partition leakage detected: combining Query #${superset.id}, Query #${partOne.id}, and this query completely partitions the ${superset.rowSet.size}-record cohort.`
                : `Complementary partition differencing detected: combining Query #${superset.id}, Query #${partOne.id}, and this query isolates ${uncovered} remaining record(s).`;
            const targetComp = comparisons.find((c) => c.comparedQueryId === partOne.id);
            if (targetComp) targetComp.differencingFlag = true;
          }
        }
      }
    }
  }

  comparisons.sort((a, b) => b.compositeSimilarity - a.compositeSimilarity);
  const topRelated = comparisons.slice(0, 5);
  const maxSimilarityScore = topRelated.length > 0 ? topRelated[0].compositeSimilarity : 0;

  return {
    maxSimilarityScore,
    differencingDetected,
    differencingReason,
    exactRepeatDetected,
    relatedQueries: topRelated,
  };
}
