"""ML-based flow anomaly & attack detection (Isolation Forest + Random Forest)
trained on real CIC-IDS2017 MachineLearningCVE CSVs with strict day-based splitting.
"""

from __future__ import annotations

import json
import time
from itertools import pairwise
from pathlib import Path
from typing import TypedDict

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.preprocessing import StandardScaler

from netsentinel.flow.tracker import FlowRecord

from .models import Alert, AttackType, Severity

FEATURE_NAMES = [
    "duration",
    "total_fwd_packets",
    "total_bwd_packets",
    "total_bytes",
    "total_bwd_bytes",
    "pkt_len_mean",
    "pkt_len_std",
    "bwd_pkt_len_mean",
    "flow_packets_s",
    "flow_bytes_s",
    "iat_mean",
    "iat_std",
    "syn_flag_count",
    "ack_flag_count",
    "fin_flag_count",
    "rst_flag_count",
    "psh_flag_count",
    "avg_pkt_size",
]

# Exact mapping from CIC-IDS2017 MachineLearningCVE columns to NetSentinel FlowRecord features
CICIDS_COLUMN_MAP = {
    "Flow Duration": "duration",
    "Total Fwd Packets": "total_fwd_packets",
    "Total Backward Packets": "total_bwd_packets",
    "Total Length of Fwd Packets": "total_bytes",
    "Total Length of Bwd Packets": "total_bwd_bytes",
    "Fwd Packet Length Mean": "pkt_len_mean",
    "Fwd Packet Length Std": "pkt_len_std",
    "Bwd Packet Length Mean": "bwd_pkt_len_mean",
    "Flow Packets/s": "flow_packets_s",
    "Flow Bytes/s": "flow_bytes_s",
    "Flow IAT Mean": "iat_mean",
    "Flow IAT Std": "iat_std",
    "SYN Flag Count": "syn_flag_count",
    "ACK Flag Count": "ack_flag_count",
    "FIN Flag Count": "fin_flag_count",
    "RST Flag Count": "rst_flag_count",
    "PSH Flag Count": "psh_flag_count",
    "Average Packet Size": "avg_pkt_size",
}

IDENTIFIER_COLUMNS = {
    "Flow ID",
    "Source IP",
    "Destination IP",
    "Source Port",
    "Destination Port",
    "Timestamp",
}

TRAIN_FILES = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
]

TEST_FILES = [
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
]

CLASS_LABELS = ["BENIGN", "ATTACK"]


class FeatureContribution(TypedDict):
    feature: str
    value: float
    contribution: float


def _load_and_clean_csvs(data_dir: Path, filenames: list[str]) -> pd.DataFrame:
    """Load CIC-IDS2017 CSVs, drop identifiers, inf/NaN, and duplicates."""
    frames: list[pd.DataFrame] = []
    for fname in filenames:
        fpath = data_dir / fname
        if not fpath.exists():
            raise FileNotFoundError(f"Missing CIC-IDS2017 file: {fpath}")
        df = pd.read_csv(fpath, low_memory=False)
        df.columns = [c.strip() for c in df.columns]

        # Drop identifier columns that leak labels
        drop_cols = [c for c in df.columns if c in IDENTIFIER_COLUMNS]
        if drop_cols:
            df = df.drop(columns=drop_cols)

        keep_cols = list(CICIDS_COLUMN_MAP.keys()) + ["Label"]
        df = df[keep_cols].rename(columns=CICIDS_COLUMN_MAP)
        frames.append(df)

    combined = pd.concat(frames, ignore_index=True)

    for col in FEATURE_NAMES:
        combined[col] = pd.to_numeric(combined[col], errors="coerce")

    combined["Label"] = combined["Label"].astype(str).str.strip()
    combined = combined.replace([np.inf, -np.inf], np.nan).dropna()
    combined = combined.drop_duplicates(subset=FEATURE_NAMES, keep="first")
    return combined


def check_feature_label_correlations(X: np.ndarray, y: np.ndarray, threshold: float = 0.95) -> dict[str, float]:
    """Return Pearson correlation of each feature with y; raise if any |r| > threshold."""
    corrs: dict[str, float] = {}
    for idx, name in enumerate(FEATURE_NAMES):
        col = X[:, idx]
        if np.std(col) < 1e-12:
            r = 0.0
        else:
            r = float(np.corrcoef(col, y)[0, 1])
        corrs[name] = round(r, 4)
        if abs(r) > threshold:
            raise ValueError(
                f"Potential label leakage: feature '{name}' has correlation {r:.4f} > {threshold}"
            )
    return corrs


def train_and_evaluate_models(
    artifacts_dir: str | Path = "ml_artifacts",
    data_dir: str | Path = "data/cicids2017",
    max_train_samples: int = 250_000,
) -> dict:
    """Train on Mon-Wed CIC-IDS2017 CSVs and evaluate on held-out Thu-Fri CSVs."""
    out_dir = Path(artifacts_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_dir = Path(data_dir)

    train_df = _load_and_clean_csvs(csv_dir, TRAIN_FILES)
    test_df = _load_and_clean_csvs(csv_dir, TEST_FILES)

    # Remove any test rows whose feature vector also appeared in train
    train_hashes = pd.util.hash_pandas_object(train_df[FEATURE_NAMES], index=False)
    test_hashes = pd.util.hash_pandas_object(test_df[FEATURE_NAMES], index=False)
    test_df = test_df[~test_hashes.isin(set(train_hashes))].reset_index(drop=True)

    train_df["y"] = (train_df["Label"] != "BENIGN").astype(int)
    test_df["y"] = (test_df["Label"] != "BENIGN").astype(int)

    # Stratified cap on training rows for fast training while keeping all test rows intact
    if len(train_df) > max_train_samples:
        benign_tr = train_df[train_df["y"] == 0].sample(
            n=min(int(max_train_samples * 0.65), (train_df["y"] == 0).sum()),
            random_state=42,
        )
        atk_tr = train_df[train_df["y"] == 1].sample(
            n=min(int(max_train_samples * 0.35), (train_df["y"] == 1).sum()),
            random_state=42,
        )
        train_df = pd.concat([benign_tr, atk_tr], ignore_index=True).sample(
            frac=1.0, random_state=42
        )

    X_train = np.log1p(np.clip(train_df[FEATURE_NAMES].to_numpy(dtype=float), 0.0, None))
    y_train = train_df["y"].to_numpy(dtype=int)
    X_test = np.log1p(np.clip(test_df[FEATURE_NAMES].to_numpy(dtype=float), 0.0, None))
    y_test = test_df["y"].to_numpy(dtype=int)

    feature_corrs = check_feature_label_correlations(X_train, y_train, threshold=0.95)

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # Fit Isolation Forest exclusively on benign Mon-Wed flows
    benign_scaled = X_train_scaled[y_train == 0]
    if len(benign_scaled) > 80_000:
        rng = np.random.default_rng(42)
        idx = rng.choice(len(benign_scaled), size=80_000, replace=False)
        benign_scaled = benign_scaled[idx]

    iso_forest = IsolationForest(
        n_estimators=100, contamination=0.05, random_state=42, n_jobs=-1
    )
    iso_forest.fit(benign_scaled)

    # Fit Random Forest on Mon-Wed labeled flows (regularized to generalize across days)
    rf_clf = RandomForestClassifier(
        n_estimators=100,
        max_depth=10,
        min_samples_leaf=50,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    rf_clf.fit(X_train_scaled, y_train)

    # Evaluate on held-out Thu-Fri flows
    y_pred = rf_clf.predict(X_test_scaled)
    acc = float(accuracy_score(y_test, y_pred))
    p_cls, r_cls, f1_cls, sup_cls = precision_recall_fscore_support(
        y_test, y_pred, labels=[0, 1], zero_division=0
    )
    macro_f1 = float(np.mean(f1_cls))
    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
    tn, fp, _fn, _tp = cm.ravel()
    fpr = float(fp / max(fp + tn, 1))

    # Per-unseen-attack-type recall breakdown on Thu-Fri
    unseen_breakdown: dict[str, dict] = {}
    for raw_label, grp in test_df.groupby("Label"):
        if raw_label == "BENIGN":
            continue
        idx_mask = (test_df["Label"] == raw_label).to_numpy()
        preds_sub = y_pred[idx_mask]
        detected = int((preds_sub == 1).sum())
        total = len(preds_sub)
        unseen_breakdown[raw_label] = {
            "total": total,
            "detected": detected,
            "recall": round(detected / max(total, 1), 4),
        }

    # Isolation Forest evaluation on Thu-Fri
    iso_raw = iso_forest.predict(X_test_scaled)
    iso_pred = (iso_raw == -1).astype(int)
    iso_p, iso_r, iso_f1, _ = precision_recall_fscore_support(
        y_test, iso_pred, average="binary", zero_division=0
    )
    iso_cm = confusion_matrix(y_test, iso_pred, labels=[0, 1])
    iso_tn, iso_fp, _, _ = iso_cm.ravel()
    iso_fpr = float(iso_fp / max(iso_fp + iso_tn, 1))

    importances = [
        {"feature": name, "importance": round(float(imp), 4)}
        for name, imp in sorted(
            zip(FEATURE_NAMES, rf_clf.feature_importances_),
            key=lambda x: x[1],
            reverse=True,
        )
    ]

    metrics = {
        "dataset": "CIC-IDS2017 MachineLearningCVE (Mon-Wed Train / Thu-Fri Test)",
        "split_strategy": "Temporal day-based split (no random split, duplicates & identifiers removed)",
        "train_samples": len(X_train),
        "test_samples": len(X_test),
        "classes": CLASS_LABELS,
        "random_forest": {
            "accuracy": round(acc, 4),
            "macro_f1": round(macro_f1, 4),
            "false_positive_rate": round(fpr, 4),
            "per_class": {
                "BENIGN": {
                    "precision": round(float(p_cls[0]), 4),
                    "recall": round(float(r_cls[0]), 4),
                    "f1": round(float(f1_cls[0]), 4),
                    "support": int(sup_cls[0]),
                },
                "ATTACK": {
                    "precision": round(float(p_cls[1]), 4),
                    "recall": round(float(r_cls[1]), 4),
                    "f1": round(float(f1_cls[1]), 4),
                    "support": int(sup_cls[1]),
                },
            },
            "precision": round(float(p_cls[1]), 4),
            "recall": round(float(r_cls[1]), 4),
            "f1": round(macro_f1, 4),
            "confusion_matrix": cm.tolist(),
            "unseen_attack_recall": unseen_breakdown,
        },
        "isolation_forest": {
            "precision": round(float(iso_p), 4),
            "recall": round(float(iso_r), 4),
            "f1": round(float(iso_f1), 4),
            "false_positive_rate": round(iso_fpr, 4),
        },
        "feature_label_correlations": feature_corrs,
        "feature_importance": importances,
        "trained_at": time.time(),
    }

    joblib.dump(
        {"scaler": scaler, "iso_forest": iso_forest, "rf_clf": rf_clf},
        out_dir / "models.joblib",
    )
    (out_dir / "model_metrics.json").write_text(json.dumps(metrics, indent=2))
    return metrics


class MLDetector:
    """Loads pre-trained CIC-IDS2017 Isolation Forest + Random Forest for live flow scoring."""

    def __init__(
        self,
        artifacts_dir: str | Path = "ml_artifacts",
        data_dir: str | Path = "data/cicids2017",
    ) -> None:
        self.artifacts_dir = Path(artifacts_dir)
        model_path = self.artifacts_dir / "models.joblib"
        metrics_path = self.artifacts_dir / "model_metrics.json"

        if not model_path.exists() or not metrics_path.exists():
            self.metrics = train_and_evaluate_models(self.artifacts_dir, data_dir=data_dir)
        else:
            self.metrics = json.loads(metrics_path.read_text())

        bundle = joblib.load(model_path)
        self.scaler: StandardScaler = bundle["scaler"]
        self.iso_forest: IsolationForest = bundle["iso_forest"]
        self.rf_clf: RandomForestClassifier = bundle["rf_clf"]
        # Force single-threaded inference so per-flow scoring never spawns joblib pools
        self.rf_clf.n_jobs = 1
        self.iso_forest.n_jobs = 1
        self._last_alert: dict[tuple[str, str], float] = {}

    def score_flow(self, flow: FlowRecord) -> dict:
        """Score a flow and explain the RF score through its decision paths."""
        raw_vec = np.array([flow.to_feature_vector()], dtype=float)
        vec = np.log1p(np.clip(raw_vec, 0.0, None))
        scaled = self.scaler.transform(vec)
        iso_pred = int(self.iso_forest.predict(scaled)[0])
        iso_score = float(-self.iso_forest.score_samples(scaled)[0])
        probs = self.rf_clf.predict_proba(scaled)[0]
        class_idx = int(np.argmax(probs))
        label = CLASS_LABELS[class_idx]
        confidence = float(probs[class_idx])
        attack_class_idx = int(np.flatnonzero(self.rf_clf.classes_ == 1)[0])
        contributions = np.zeros(len(FEATURE_NAMES), dtype=float)
        baseline = 0.0

        # Each tree's node values are class probabilities. Summing the change
        # across each visited split gives an additive, model-faithful path
        # explanation for the forest's attack probability.
        for tree_model in self.rf_clf.estimators_:
            tree = tree_model.tree_
            path = tree_model.decision_path(scaled)
            nodes = path.indices[path.indptr[0] : path.indptr[1]]

            def attack_probability(tree_model, node_idx: int) -> float:
                counts = tree_model.tree_.value[node_idx][0]
                total = float(np.sum(counts))
                return float(counts[attack_class_idx] / total) if total else 0.0

            baseline += attack_probability(tree_model, int(nodes[0]))
            for parent, child in pairwise(nodes):
                feature_idx = int(tree.feature[parent])
                if feature_idx >= 0:
                    contributions[feature_idx] += attack_probability(tree_model, int(child)) - attack_probability(tree_model, int(parent))

        tree_count = max(len(self.rf_clf.estimators_), 1)
        baseline /= tree_count
        contributions /= tree_count
        contribution_rows: list[FeatureContribution] = [
                {
                    "feature": FEATURE_NAMES[idx],
                    "value": float(raw_vec[0, idx]),
                    "contribution": round(float(contributions[idx]), 6),
                }
                for idx in range(len(FEATURE_NAMES))
                if abs(contributions[idx]) > 1e-6
        ]
        top_contributions = sorted(
            contribution_rows,
            key=lambda item: abs(item["contribution"]),
            reverse=True,
        )[:5]

        return {
            "label": label,
            "is_attack": label != "BENIGN" or iso_pred == -1,
            "rf_confidence": confidence,
            "iso_anomaly": iso_pred == -1,
            "iso_score": iso_score,
            "rf_attack_probability": float(probs[attack_class_idx]),
            "rf_baseline_probability": baseline,
            "feature_contributions": top_contributions,
        }

    def evaluate_flow(self, flow: FlowRecord, min_packets: int = 10) -> Alert | None:
        """Score an active flow and return an Alert if anomalous with high confidence."""
        if flow.packets < min_packets:
            return None

        now = flow.last_time or time.time()
        pair = (flow.key.src_ip, flow.key.dst_ip)
        last = self._last_alert.get(pair)
        if last is not None and (now - last) < 15.0:
            return None

        res = self.score_flow(flow)
        if res["label"] == "BENIGN" and not res["iso_anomaly"]:
            return None
        if res["label"] != "BENIGN" and res["rf_confidence"] < 0.70:
            return None

        self._last_alert[pair] = now
        conf = res["rf_confidence"] if res["label"] != "BENIGN" else min(0.85, res["iso_score"])
        leading_factors = sorted(
            res["feature_contributions"],
            key=lambda item: abs(item["contribution"]),
            reverse=True,
        )[:3]
        factor_summary = ", ".join(
            f"{factor['feature']} ({factor['contribution'] * 100:+.1f} pp)"
            for factor in leading_factors
        ) or "no dominant RF path factors"

        return Alert(
            attack_type=AttackType.ML_ANOMALY,
            source_ip=flow.key.src_ip,
            target_ip=flow.key.dst_ip,
            severity=Severity.HIGH if conf >= 0.85 else Severity.MEDIUM,
            confidence=float(conf),
            detector="ml",
            timestamp=now,
            explanation=(
                f"ML ensemble flagged flow {flow.key.src_ip}->{flow.key.dst_ip}:{flow.key.dst_port} "
                f"as {res['label']} (RF confidence={res['rf_confidence']:.2f}, "
                f"IsolationForest anomaly={res['iso_anomaly']}, pps={flow.pps:.1f}). "
                f"Top RF path factors: {factor_summary}."
            ),
            evidence={
                "predicted_class": res["label"],
                "rf_confidence": round(res["rf_confidence"], 4),
                "iso_anomaly": res["iso_anomaly"],
                "iso_score": round(res["iso_score"], 4),
                "explanation_method": "random_forest_decision_path",
                "rf_attack_probability": round(res["rf_attack_probability"], 4),
                "rf_baseline_probability": round(res["rf_baseline_probability"], 4),
                "feature_contributions": res["feature_contributions"],
                "flow_pps": round(flow.pps, 2),
                "flow_packets": flow.packets,
            },
        )
