.PHONY: setup run test test-ui test-browser check verify-evidence status sensor-smoke live-lab benchmark benchmark-abc mixed-live load-evidence ml-setup ml-download ml-train ml-evaluate package
PY=.venv/bin/python
setup:
	bash scripts/setup.sh
run:
	bash scripts/run.sh
test:
	$(PY) -m pytest -q
test-ui:
	npm test
test-browser:
	npx playwright test
check: verify-evidence
	python3 scripts/check_repo.py
	$(PY) -m pytest -q
	node --check frontend/app.js
verify-evidence:
	$(PY) scripts/verify_evidence.py
status:
	python3 scripts/status.py
sensor-smoke:
	bash scripts/sensor-smoke.sh
live-lab:
	$(PY) scripts/live_lab.py
benchmark:
	$(PY) scripts/benchmark.py
benchmark-abc:
	$(PY) scripts/benchmark_abc.py
mixed-live:
	$(PY) scripts/mixed_live.py
load-evidence:
	$(PY) scripts/load_evidence.py
ml-setup:
	$(PY) -m pip install -r requirements-ml.txt
ml-download:
	$(PY) scripts/download_ml.py
ml-train:
	$(PY) scripts/train_ml.py
ml-evaluate:
	$(PY) scripts/evaluate_ml_lab.py --public-report output/ml-public/public-report.json --output output/ml-public
package:
	python3 scripts/package.py

.PHONY: ml-train-enhanced ml-prepare-fusion ml-evaluate-enhanced
ml-train-enhanced:
	$(PY) scripts/train_ml_enhanced.py
ml-prepare-fusion:
	$(PY) scripts/prepare_ml_fusion.py
ml-evaluate-enhanced:
	$(PY) scripts/evaluate_ml_enhanced.py

.PHONY: ml-prepare-adaptation ml-train-adaptation ml-train-calibration
ml-prepare-adaptation:
	$(PY) scripts/prepare_ml_adaptation.py
ml-train-adaptation:
	$(PY) scripts/train_ml_adaptation.py --public-report output/ml-enhanced/public-report.json
ml-train-calibration:
	$(PY) scripts/train_ml_calibration.py
