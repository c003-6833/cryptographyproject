# CryptoBench

Times key establishment, digital signatures and authenticated encryption with pyca/cryptography (>= 50).

## Run the benchmark (on each machine)

```bash
git clone <your-repo-url> && cd <repo>
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
python my_project.py results/run-1    # use results/run-2 on the second environment
```

Close other programs first. On a laptop, plug in the charger for the "usual machine" run.
Expect a long run: RSA-7680 key generation (21 times, for both OAEP and PSS) takes the most time.

## Make tables and plots (any machine, after the runs)

```bash
pip install -r requirements-analysis.txt
python analyze.py results/run-1
python analyze.py results/run-2
```

Outputs: `summary.csv`, `tables.md`, `kem.png`, `signature.png`, `aead.png` in each results folder.

## Layout

- `my_project.py`: the benchmark. Writes `raw.csv` and `environment.txt`.
- `analyze.py`: builds tables and plots from `raw.csv`.
- `results/run-1/`, `results/run-2/`: raw data from the two environments.
