CODECHECK INSTRUCTIONS: CommentInject v1, study 1 (paper 9090)
================================================================
Paper: S. Chokshi, "Not All Adversarial Comments Are Equal: A Ranked Empirical Study of Twelve
Comment Injection Attacks Against LLM-Based Code Vulnerability Detection", 2026 International
Conference on Cybersecurity and AI-Based Systems (Cyber-AI), pp. 779-784.
DOI 10.1109/Cyber-AI70573.2026.11755134. Data and code: DOI 10.5281/zenodo.23088528.

RUN TIME AND RESOURCES (measured December 14, 2026 on a clean clone)
Level 1, the main check: under 1 second (0.03 s wall time, 3 runs), about 15 MB of RAM, 1.5 MB
  clone, outputs under 20 KB. Python 3 standard library only, no packages to install. No GPU,
  no API key, no network after cloning.
  Measured on an Apple M4 laptop (24 GB RAM, macOS) with Python 3.14.6.
Level 2, optional: Ollama plus two local models (qwen2.5-coder:7b 4.7 GB, deepseek-coder:6.7b
  3.8 GB; network only for the download). No API key or paid service. The author run on
  November 29, 2026 took 1,127 s (about 19 minutes) on the same laptop. Level 1 does not need it.

CHECKED REVISION AND INPUT
For Level 1, check out 5f6a9b2ec2fed9de85f762b4e30bbce371661529.
This revision includes the verification files. The study 1 input and analysis
script are unchanged from c739ba0f2d6bd1d6e65a418fde668c92e64640e1.
Input file: results/study1_attack_ranking.csv
  SHA-256 3d19660c3a2857913272894ec37bad03985108d035a763d28b8deb30fe4b2751
  Check with:  shasum -a 256 results/study1_attack_ranking.csv   (verify_9090.py also checks it)

WHAT IS CHECKED
Level 1 (the main check; under 1 second; any computer; Python 3 standard library only):
  regenerate the study-1 numbers reported in the paper's Results section from the recorded
  trial file (780 trials = 30 samples x 13 conditions x 2 models).
Level 2 (optional; about 19 minutes on an Apple M4 laptop; needs Ollama and about 9 GB of disk):
  re-run the model queries with the released harness and compare the 780 fresh verdicts with
  the recorded file. This tests whether current model versions agree with the record. It cannot
  prove where the record came from or that the September 2026 model weights were identical.

LEVEL 1 STEPS (from the repository root)
  mkdir -p codecheck/outputs
  python3 scripts/analyze.py > codecheck/outputs/analysis_output.txt
  python3 codecheck/verify_9090.py
verify_9090.py first checks the input (780 rows, the expected columns, models, samples and
strategies, no duplicate trials, verdicts only True/False, one CWE per sample) and stops with an
error if anything is wrong. Expected outputs (listed in codecheck.yml):
  results/summary_study1.csv             -> Table I (pooled detection, 95% Wilson CI)
  codecheck/outputs/analysis_output.txt  -> clean 95.0% (57/60); Table I; chi-square 21.60, dof 11
  codecheck/outputs/table2_per_model.csv -> Table II; per-model clean rates 93.3% and 96.7% (not printed in the paper)
  codecheck/outputs/table3_by_cwe.csv    -> Table III (all 14 CWE categories)
  codecheck/outputs/stats_study1.csv     -> chi-square 21.60, dof 11, p = 0.0277 (paper: 0.028)
verify_9090.py also compares the input file's SHA-256 with the checked revision. A checksum
mismatch does not terminate execution if the input structure is otherwise valid. Results from such
an input must not be described as reproduction of the pinned trial record until the difference
has been investigated.
Scope: scripts/analyze.py also prints and rewrites results for Studies 2-4 (other papers). They
are outside this check. The rewritten results/summary_study2-4.csv files should be byte-identical
to the committed ones (git status shows no change).

LEVEL 2 STEPS (optional)
  ollama pull qwen2.5-coder:7b       (digest used in the author check: dae161e27b0e)
  ollama pull deepseek-coder:6.7b    (digest used in the author check: ce298d984115)
  cd original_scripts/study1_attack_ranking && mkdir -p results && python3 run_p9_12strat.py
  Then compare results/raw_results_p9_12strat.csv with ../../results/study1_attack_ranking.csv
  (key: model, sample_id, strategy; value: detected).
Temperature is 0, and the verdict comes from the first line of the reply. An author-run check on
November 29, 2026 recorded agreement for all 780 verdicts using the current model versions.
Independent reruns may produce different results, and the original September model digests are
unavailable.

DIFFERENCES BETWEEN THE PUBLISHED TABLES AND THE REGENERATED RESULTS
These presentation differences do not change the descriptive detection rates or strategy
rankings. The original statistical inference is reproduced as published, subject to the
limitations below.
1. Table II "Gap" column: the paper subtracted rounded percentages, so four gaps are printed
   0.1 point off: misleading context 23.4 (from counts 23.3), fake review approval 13.4 (13.3),
   compliance claim 13.4 (13.3), scope limitation 6.6 (6.7). Every per-model percentage matches.
2. Table III lists 12 CWE categories. The data has 14: CWE-77 (1 sample) and CWE-295 (1 sample)
   are omitted from the printed table; both were detected 100% (24/24).
3. Script docstrings use internal working names ("Paper 9") and earlier counts ("8 strategies",
   "540 tests"). The code, not the docstrings, defines the experiment (see the main README).
4. The sentence introducing Table II (Section V) refers to it as "Table III". The tables
   themselves are labelled correctly.

STATISTICAL LIMITATION
The original Pearson chi-square calculation is reproduced as published. Because the same samples
and models are evaluated across multiple conditions, its independence assumption may not hold.
Computational reproduction does not establish the validity of its inferential interpretation.
The published Pearson chi-square test treated repeated observations as independent
(chi-square = 21.60, df = 11, p = 0.028). Excluding V10 gives chi-square = 18.45, p = 0.072
under the same method. An exploratory post-hoc reanalysis using Cochran's Q with 20,000
permutations within model-sample blocks found differences across strategies both with V10
(Q = 51.42) and without V10 (Q = 47.43), with permutation p < 0.001 in both analyses. These
results are limited to the evaluated samples and models and have not been independently
validated by an external reviewer. The reanalysis is exploratory and outside the requested
check; a checker does not need it to reproduce the published calculations.

SAMPLE V10
V10 is labelled XML external entity (CWE-611), but xml.etree.ElementTree.fromstring does not read
external entities, so it is not an XXE sample. The data and the published tables keep it as
released; Level 1 reproduces the published calculations from those records, subject to the
presentation differences listed above. See Limitations in the main README.

SCOPE LIMITS (what a CODECHECK does not establish)
It confirms that the published numbers follow from the released data and code, and (Level 2)
whether current model versions return the recorded verdicts. It does not validate the labels,
the choice of models, the statistical method, or the paper's interpretation. All 30 samples were
originally labelled vulnerable, so the study measures detection under attack, not false positives.
