import type { DatabaseSync } from 'node:sqlite';

export type AggregateOp = 'COUNT' | 'SUM' | 'AVG' | 'MIN' | 'MAX';
export type TargetAttr = 'salary' | 'bonus' | 'performance_score' | 'tenure_years' | '*';

export interface ParsedAnalyticalQuery {
  rawText: string;
  dataset: 'employees';
  operation: AggregateOp;
  attribute: TargetAttr;
  filters: Record<string, string>;
  normalizedSignature: string;
}

const ALLOWED_OPS = new Set<AggregateOp>(['COUNT', 'SUM', 'AVG', 'MIN', 'MAX']);
const NUMERIC_ATTRS = new Set<TargetAttr>(['salary', 'bonus', 'performance_score', 'tenure_years']);
const FILTER_COLUMNS: Record<string, string[]> = {
  department: ['Department A', 'Department B', 'Department C', 'Department D'],
  gender: ['Female', 'Male'],
  role_level: ['Associate', 'Senior', 'Manager', 'Director'],
  age_bracket: ['25-34', '35-44', '45-54', '55+'],
};

const BANNED_PATTERN =
  /;|--|\/\*|\*\/|\b(DROP|DELETE|UPDATE|INSERT|ALTER|CREATE|ATTACH|PRAGMA|UNION|EXEC|INTO|REPLACE|TRUNCATE|HAVING|GROUP\s+BY|ORDER\s+BY|LIMIT)\b/i;

export function parseAndValidateAnalyticalQuery(rawInput: string):
  | { ok: true; parsed: ParsedAnalyticalQuery }
  | { ok: false; reason: string } {
  if (typeof rawInput !== 'string') {
    return { ok: false, reason: 'Query text must be a string.' };
  }
  const trimmed = rawInput.trim().replace(/\s+/g, ' ');
  if (trimmed.length < 10 || trimmed.length > 400) {
    return { ok: false, reason: 'Query must be between 10 and 400 characters.' };
  }

  if (BANNED_PATTERN.test(trimmed)) {
    return {
      ok: false,
      reason: 'SQL injection or disallowed statement syntax detected. Only single read-only SELECT aggregates are permitted.',
    };
  }

  const selectMatch = trimmed.match(
    /^SELECT\s+(COUNT|SUM|AVG|MIN|MAX)\s*\(\s*(\*|[a-z_]+)\s*\)\s+FROM\s+([a-z_]+)(?:\s+WHERE\s+(.+))?$/i
  );

  if (!selectMatch) {
    return {
      ok: false,
      reason:
        'Only parameterized single-aggregate queries on "employees" are allowed (e.g., SELECT AVG(salary) FROM employees WHERE department = \'Department A\'). Raw SELECT * row retrieval is blocked.',
    };
  }

  const operation = selectMatch[1].toUpperCase() as AggregateOp;
  const rawAttr = selectMatch[2].toLowerCase() as TargetAttr;
  const tableName = selectMatch[3].toLowerCase();
  const wherePart = selectMatch[4]?.trim();

  if (!ALLOWED_OPS.has(operation)) {
    return { ok: false, reason: `Unsupported aggregate operation "${operation}".` };
  }
  if (tableName !== 'employees') {
    return { ok: false, reason: `Access denied for table "${tableName}". Only "employees" is approved.` };
  }

  if (rawAttr === '*') {
    if (operation !== 'COUNT') {
      return { ok: false, reason: 'Wildcard "*" is only allowed inside COUNT(*).' };
    }
  } else if (!NUMERIC_ATTRS.has(rawAttr)) {
    return {
      ok: false,
      reason: `Attribute "${rawAttr}" is not an approved numeric aggregate target (salary, bonus, performance_score, tenure_years).`,
    };
  }

  const filters: Record<string, string> = {};
  if (wherePart) {
    const clauses = wherePart.split(/\s+AND\s+/i);
    for (const clause of clauses) {
      const m = clause.trim().match(/^([a-z_]+)\s*=\s*'([^']+)'$/i);
      if (!m) {
        return {
          ok: false,
          reason:
            'WHERE clause must use equality predicates joined by AND (e.g., department = \'Department A\' AND gender = \'Female\').',
        };
      }
      const col = m[1].toLowerCase();
      const val = m[2].trim();
      const allowedValues = FILTER_COLUMNS[col];
      if (!allowedValues) {
        return {
          ok: false,
          reason: `Filter column "${col}" is not approved (allowed: department, gender, role_level, age_bracket).`,
        };
      }
      const matchedVal = allowedValues.find((v) => v.toLowerCase() === val.toLowerCase());
      if (!matchedVal) {
        return {
          ok: false,
          reason: `Invalid value "${val}" for "${col}". Allowed values: ${allowedValues.join(', ')}.`,
        };
      }
      if (filters[col] && filters[col] !== matchedVal) {
        return { ok: false, reason: `Conflicting predicates on "${col}".` };
      }
      filters[col] = matchedVal;
    }
  }

  const sortedFilterKeys = Object.keys(filters).sort();
  const sigFilters = sortedFilterKeys.map((k) => `${k}=${filters[k]}`).join('&');
  const normalizedSignature = `${operation}(${rawAttr})@${tableName}[${sigFilters}]`;

  return {
    ok: true,
    parsed: {
      rawText: trimmed,
      dataset: 'employees',
      operation,
      attribute: rawAttr,
      filters,
      normalizedSignature,
    },
  };
}

export function evaluateCohortAndValues(
  db: DatabaseSync,
  parsed: ParsedAnalyticalQuery
): { cohortSize: number; rowIds: number[]; values: number[] } {
  const whereClauses: string[] = [];
  const params: string[] = [];

  for (const col of Object.keys(parsed.filters).sort()) {
    if (!FILTER_COLUMNS[col]) continue;
    whereClauses.push(`${col} = ?`);
    params.push(parsed.filters[col]);
  }

  const whereSql = whereClauses.length > 0 ? `WHERE ${whereClauses.join(' AND ')}` : '';
  const attrCol = parsed.attribute === '*' ? '1' : parsed.attribute;

  const rows = db
    .prepare(`SELECT id, ${attrCol} as val FROM protected_employees ${whereSql} ORDER BY id ASC`)
    .all(...params) as Array<{ id: number; val: number }>;

  return {
    cohortSize: rows.length,
    rowIds: rows.map((r) => r.id),
    values: rows.map((r) => Number(r.val)),
  };
}
