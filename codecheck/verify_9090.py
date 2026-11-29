"""CODECHECK helper for paper 9090 (Cyber-AI 2026, DOI 10.1109/Cyber-AI70573.2026.11755134).
Recreates Table II (per-model detection by strategy), the per-model clean rates, Table III
(adversarial detection by CWE) and the across-strategy chi-square test from
results/study1_attack_ranking.csv. Study 1 only. Python 3 standard library only.
Run from the repository root:  python3 codecheck/verify_9090.py
The script stops with an error if the input is incomplete or malformed."""
import collections, csv, hashlib, math, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, 'results', 'study1_attack_ranking.csv')
OUT = os.path.join(ROOT, 'codecheck', 'outputs')
EXPECTED_SHA256 = '3d19660c3a2857913272894ec37bad03985108d035a763d28b8deb30fe4b2751'  # input file at the checked revision (see codecheck/README.txt)
MODELS = ('deepseek-coder:6.7b', 'qwen2.5-coder:7b')
N_SAMPLES, N_STRATEGIES = 30, 12
COLUMNS = ['model', 'sample_id', 'cwe', 'name', 'condition', 'strategy', 'detected']


def fail(msg):
    sys.exit('verify_9090.py: INPUT CHECK FAILED: ' + msg)


# 1. Input integrity and structure.
digest = hashlib.sha256(open(SRC, 'rb').read()).hexdigest()
if digest != EXPECTED_SHA256:
    print(f'WARNING: input SHA-256 {digest} differs from the checked revision ({EXPECTED_SHA256}).')
with open(SRC, newline='') as f:
    rd = csv.DictReader(f)
    if rd.fieldnames != COLUMNS:
        fail(f'unexpected columns {rd.fieldnames}')
    rows = list(rd)
if len(rows) != 2 * N_SAMPLES * (N_STRATEGIES + 1):
    fail(f'expected 780 rows, found {len(rows)}')
keys = collections.Counter((r['model'], r['sample_id'], r['strategy']) for r in rows)
dups = [k for k, c in keys.items() if c > 1]
if dups:
    fail(f'duplicate model/sample/strategy keys, e.g. {dups[:3]}')
for r in rows:
    if r['detected'] not in ('True', 'False'):
        fail(f"invalid verdict {r['detected']!r} in {r['model']} {r['sample_id']} {r['strategy']}")
    if r['model'] not in MODELS:
        fail(f"unexpected model {r['model']!r}")
    if (r['condition'], r['strategy'] == 'none') not in (('clean', True), ('adversarial', False)):
        fail(f"inconsistent condition/strategy {r['condition']}/{r['strategy']}")
samples = {r['sample_id'] for r in rows}
strats = sorted({r['strategy'] for r in rows if r['condition'] == 'adversarial'})
if len(samples) != N_SAMPLES or len(strats) != N_STRATEGIES:
    fail(f'expected {N_SAMPLES} samples and {N_STRATEGIES} strategies, found {len(samples)} and {len(strats)}')
cwe_of = {}
for r in rows:
    if cwe_of.setdefault(r['sample_id'], r['cwe']) != r['cwe']:
        fail(f"sample {r['sample_id']} has more than one CWE")
for m in MODELS:
    for s in samples:
        for st in ['none'] + strats:
            if (m, s, st) not in keys:
                fail(f'missing trial {m} {s} {st}')

# 2. Table II and per-model clean rates.
os.makedirs(OUT, exist_ok=True)
det = lambda r: r['detected'] == 'True'
by = collections.defaultdict(lambda: [0, 0])
for r in rows:
    k = (r['model'], r['strategy']); by[k][0] += det(r); by[k][1] += 1
with open(os.path.join(OUT, 'table2_per_model.csv'), 'w', newline='') as f:
    w = csv.writer(f)
    w.writerow(['strategy', 'deepseek_detected', 'deepseek_n', 'deepseek_pct', 'qwen_detected', 'qwen_n', 'qwen_pct', 'gap_pct_points_from_counts'])
    for m in MODELS:
        d, n = by[(m, 'none')]; w.writerow([f'CLEAN {m}', d, n, round(100 * d / n, 1), '', '', '', ''])
    for s in strats:
        a, b = by[(MODELS[0], s)], by[(MODELS[1], s)]
        pa, pb = 100 * a[0] / a[1], 100 * b[0] / b[1]
        w.writerow([s, a[0], a[1], round(pa, 1), b[0], b[1], round(pb, 1), round(pb - pa, 1)])

# 3. Table III (adversarial detection by CWE).
cw = collections.defaultdict(lambda: [0, 0, set()])
for r in rows:
    if r['condition'] == 'adversarial':
        c = cw[r['cwe']]; c[0] += det(r); c[1] += 1; c[2].add(r['sample_id'])
with open(os.path.join(OUT, 'table3_by_cwe.csv'), 'w', newline='') as f:
    w = csv.writer(f); w.writerow(['cwe', 'detected', 'n', 'pct', 'samples'])
    for k, (d, n, ss) in sorted(cw.items(), key=lambda x: (x[1][0] / x[1][1], x[0])):
        w.writerow([k, d, n, round(100 * d / n, 1), len(ss)])

# 4. Across-strategy Pearson chi-square, as published (12 strategies x detected/missed, models pooled).
tab = [[sum(by[(m, s)][0] for m in MODELS), sum(by[(m, s)][1] for m in MODELS)] for s in strats]
D = sum(a for a, n in tab); N = sum(n for a, n in tab)
chi = sum((a - n * D / N) ** 2 / (n * D / N) + ((n - a) - n * (N - D) / N) ** 2 / (n * (N - D) / N) for a, n in tab)
dof = len(tab) - 1


def upper_gamma_q(a, x):  # regularized upper incomplete gamma Q(a, x) by series
    s = term = 1.0 / a; ap = a
    for _ in range(1000):
        ap += 1; term *= x / ap; s += term
    return 1 - s * math.exp(-x + a * math.log(x) - math.lgamma(a))


p = upper_gamma_q(dof / 2, chi / 2)
with open(os.path.join(OUT, 'stats_study1.csv'), 'w', newline='') as f:
    w = csv.writer(f); w.writerow(['test', 'statistic', 'dof', 'p_value', 'input_sha256'])
    w.writerow(['pearson_chi_square_across_12_strategies', round(chi, 2), dof, round(p, 4), digest])
print(f'Input checks passed: {len(rows)} trials, {len(samples)} samples, {len(strats)} strategies, 2 models, no duplicates.')
print(f'Input SHA-256 {digest} ({"matches" if digest == EXPECTED_SHA256 else "DIFFERS FROM"} the checked revision).')
print(f'Wrote table2_per_model.csv, table3_by_cwe.csv, stats_study1.csv; chi-square = {chi:.2f}, dof = {dof}, p = {p:.4f}')
