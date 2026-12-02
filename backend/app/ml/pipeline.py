"""Leak-free ML training, evaluation, feature selection, stacking, and zero-day anomaly pipeline."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from imblearn.over_sampling import SMOTE
from imblearn.pipeline import Pipeline as ImbPipeline
from lightgbm import LGBMClassifier
from sklearn.ensemble import (
    ExtraTreesClassifier,
    IsolationForest,
    RandomForestClassifier,
    StackingClassifier,
)
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, MinMaxScaler
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

from app.core.config import settings
from app.ml.dataset import FEATURE_COLUMNS, generate_cicids2017_benchmark


MODEL_BUNDLE_PATH = settings.artifacts_dir / "sentinel_bundle.joblib"
BENCHMARK_JSON_PATH = settings.artifacts_dir / "benchmark_report.json"


@dataclass
class PredictionResult:
    attack_class: str
    confidence: float
    anomaly_score: float
    is_zero_day_anomaly: bool
    probabilities: dict[str, float]
    top_contributing_features: list[dict[str, Any]]
    base_model_votes: dict[str, str]


def _compute_tpr_fpr(cm: np.ndarray, benign_idx: int | None) -> tuple[float, float]:
    """Compute attack True Positive Rate (DR) and False Positive Rate across normal vs attack."""
    if benign_idx is None or cm.shape[0] < 2:
        total = cm.sum()
        correct = np.trace(cm)
        return float(correct / max(total, 1)), 0.0

    benign_total = cm[benign_idx, :].sum()
    false_positives = benign_total - cm[benign_idx, benign_idx]
    fpr = float(false_positives / max(benign_total, 1))

    attack_mask = np.ones(cm.shape[0], dtype=bool)
    attack_mask[benign_idx] = False
    attack_total = cm[attack_mask, :].sum()
    # Any attack predicted as non-benign counts as attack detected; strict diagonal also informative
    attack_detected = cm[attack_mask, :][:, attack_mask].sum()
    tpr = float(attack_detected / max(attack_total, 1))
    return tpr, fpr


def _build_base_models(random_state: int = 42) -> dict[str, Any]:
    return {
        "Decision Tree": DecisionTreeClassifier(max_depth=18, min_samples_leaf=2, random_state=random_state),
        "Random Forest": RandomForestClassifier(n_estimators=120, max_depth=20, random_state=random_state, n_jobs=-1),
        "Extra Trees": ExtraTreesClassifier(n_estimators=120, max_depth=22, random_state=random_state, n_jobs=-1),
        "XGBoost": XGBClassifier(
            n_estimators=120,
            max_depth=6,
            learning_rate=0.12,
            subsample=0.9,
            colsample_bytree=0.9,
            eval_metric="mlogloss",
            random_state=random_state,
            n_jobs=-1,
        ),
        "LightGBM": LGBMClassifier(
            n_estimators=120,
            learning_rate=0.1,
            num_leaves=31,
            random_state=random_state,
            verbose=-1,
            n_jobs=-1,
        ),
    }


def _evaluate_model(
    name: str,
    model: Any,
    X_test: np.ndarray,
    y_test: np.ndarray,
    class_names: list[str],
    train_seconds: float,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    y_pred = model.predict(X_test)
    infer_ms = (time.perf_counter() - t0) * 1000.0

    acc = float(accuracy_score(y_test, y_pred))
    prec, rec, f1, _ = precision_recall_fscore_support(y_test, y_pred, average="weighted", zero_division=0)
    _, _, macro_f1, _ = precision_recall_fscore_support(y_test, y_pred, average="macro", zero_division=0)
    cm = confusion_matrix(y_test, y_pred, labels=list(range(len(class_names))))
    benign_idx = class_names.index("BENIGN") if "BENIGN" in class_names else None
    tpr, fpr = _compute_tpr_fpr(cm, benign_idx)

    report_dict = classification_report(
        y_test,
        y_pred,
        labels=list(range(len(class_names))),
        target_names=class_names,
        output_dict=True,
        zero_division=0,
    )
    per_class = [
        {
            "label": cls,
            "precision": round(float(report_dict[cls]["precision"]), 4),
            "recall": round(float(report_dict[cls]["recall"]), 4),
            "f1_score": round(float(report_dict[cls]["f1-score"]), 4),
            "support": int(report_dict[cls]["support"]),
        }
        for cls in class_names
    ]

    return {
        "name": name,
        "accuracy": round(acc, 5),
        "precision": round(float(prec), 5),
        "recall": round(float(rec), 5),
        "f1_weighted": round(float(f1), 5),
        "f1_macro": round(float(macro_f1), 5),
        "tpr": round(tpr, 5),
        "fpr": round(fpr, 5),
        "train_seconds": round(train_seconds, 3),
        "inference_ms_total": round(infer_ms, 2),
        "confusion_matrix": cm.tolist(),
        "per_class": per_class,
    }


def _train_suite(
    X_train_df: pd.DataFrame,
    X_test_df: pd.DataFrame,
    y_train: np.ndarray,
    y_test: np.ndarray,
    feature_names: list[str],
    class_names: list[str],
    random_state: int = 42,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], MinMaxScaler]:
    """Train all base models + out-of-fold Stacking Ensemble strictly on X_train."""
    # Fit scaler strictly on training split (fixes data leakage in original 2023 report!)
    scaler = MinMaxScaler()
    X_train_scaled = scaler.fit_transform(X_train_df.values)
    X_test_scaled = scaler.transform(X_test_df.values)

    # Apply SMOTE strictly on training split for minority classes (fixes leakage + deprecated n_jobs)
    counts = pd.Series(y_train).value_counts()
    target_min = min(600, int(counts.max() * 0.25))
    sampling_strategy = {
        int(cls): target_min for cls, cnt in counts.items() if cnt < target_min and cnt >= 6
    }
    if sampling_strategy:
        smote = SMOTE(sampling_strategy=sampling_strategy, random_state=random_state)
        X_train_res, y_train_res = smote.fit_resample(X_train_scaled, y_train)
    else:
        X_train_res, y_train_res = X_train_scaled, y_train

    base_models = _build_base_models(random_state=random_state)
    trained_models: dict[str, Any] = {}
    metrics_list: list[dict[str, Any]] = []
    importances_acc = np.zeros(len(feature_names), dtype=float)
    imp_count = 0

    for name, clf in base_models.items():
        t0 = time.perf_counter()
        clf.fit(X_train_res, y_train_res)
        elapsed = time.perf_counter() - t0
        trained_models[name] = clf
        metrics_list.append(_evaluate_model(name, clf, X_test_scaled, y_test, class_names, elapsed))

        if hasattr(clf, "feature_importances_"):
            raw_imp = np.asarray(clf.feature_importances_, dtype=float)
            total_imp = raw_imp.sum()
            if total_imp > 0:
                importances_acc += raw_imp / total_imp
                imp_count += 1

    # Out-of-fold Stacking Classifier (fixes in-sample leakage in original report!)
    stack_estimators = [
        ("dt", DecisionTreeClassifier(max_depth=18, min_samples_leaf=2, random_state=random_state)),
        ("rf", RandomForestClassifier(n_estimators=100, max_depth=20, random_state=random_state, n_jobs=-1)),
        ("et", ExtraTreesClassifier(n_estimators=100, max_depth=22, random_state=random_state, n_jobs=-1)),
        (
            "xgb",
            XGBClassifier(
                n_estimators=100,
                max_depth=6,
                learning_rate=0.12,
                eval_metric="mlogloss",
                random_state=random_state,
                n_jobs=-1,
            ),
        ),
        (
            "lgbm",
            LGBMClassifier(
                n_estimators=100,
                learning_rate=0.1,
                random_state=random_state,
                verbose=-1,
                n_jobs=-1,
            ),
        ),
    ]
    stacking = StackingClassifier(
        estimators=stack_estimators,
        final_estimator=LogisticRegression(max_iter=1000, random_state=random_state),
        cv=3,
        n_jobs=-1,
    )
    t0 = time.perf_counter()
    stacking.fit(X_train_res, y_train_res)
    stack_elapsed = time.perf_counter() - t0
    trained_models["Stacking Ensemble"] = stacking
    metrics_list.append(_evaluate_model("Stacking Ensemble", stacking, X_test_scaled, y_test, class_names, stack_elapsed))

    avg_imp = importances_acc / max(imp_count, 1)
    feature_ranking = sorted(
        [
            {"feature": feat, "importance": round(float(score), 5)}
            for feat, score in zip(feature_names, avg_imp)
        ],
        key=lambda x: x["importance"],
        reverse=True,
    )

    return trained_models, metrics_list, feature_ranking, scaler


def train_and_persist_models(scale: float = 1.0, random_state: int = 42) -> dict[str, Any]:
    """Train full-feature and top-90%-selected-feature suites + IsolationForest anomaly detector."""
    df = generate_cicids2017_benchmark(seed=random_state, scale=scale)
    X_df = df[FEATURE_COLUMNS].replace([np.inf, -np.inf], np.nan).fillna(0.0)
    y_raw = df["Label"].values

    label_encoder = LabelEncoder()
    y = label_encoder.fit_transform(y_raw)
    class_names = [str(c) for c in label_encoder.classes_]

    X_train_df, X_test_df, y_train, y_test = train_test_split(
        X_df,
        y,
        test_size=0.2,
        random_state=random_state,
        stratify=y,
    )

    # 1. All-Features Suite
    full_models, full_metrics, feature_ranking, full_scaler = _train_suite(
        X_train_df,
        X_test_df,
        y_train,
        y_test,
        FEATURE_COLUMNS,
        class_names,
        random_state=random_state,
    )

    # 2. Top-90% Cumulative Importance Feature Selection Suite (leak-free: derived solely from train set!)
    cum_sum = 0.0
    selected_features: list[str] = []
    for item in feature_ranking:
        selected_features.append(item["feature"])
        cum_sum += item["importance"]
        if cum_sum >= 0.90 and len(selected_features) >= 8:
            break

    fs_models, fs_metrics, _, fs_scaler = _train_suite(
        X_train_df[selected_features],
        X_test_df[selected_features],
        y_train,
        y_test,
        selected_features,
        class_names,
        random_state=random_state,
    )

    # 3. Unsupervised Zero-Day Anomaly Detector trained strictly on BENIGN traffic in train split
    benign_idx = class_names.index("BENIGN") if "BENIGN" in class_names else 0
    X_train_scaled = full_scaler.transform(X_train_df.values)
    X_benign = X_train_scaled[y_train == benign_idx]
    iso_forest = IsolationForest(n_estimators=150, contamination=0.03, random_state=random_state, n_jobs=-1)
    iso_forest.fit(X_benign)

    # Compute benign baseline stats for per-flow feature attribution
    benign_means = X_train_df[y_train == benign_idx].mean().to_dict()
    benign_stds = X_train_df[y_train == benign_idx].std().replace(0, 1.0).to_dict()

    benchmark_report = {
        "dataset": {
            "name": "CICIDS2017 Hybrid Benchmark",
            "total_samples": int(len(df)),
            "train_samples": int(len(X_train_df)),
            "test_samples": int(len(X_test_df)),
            "total_features": len(FEATURE_COLUMNS),
            "selected_features_count": len(selected_features),
            "selected_features": selected_features,
            "classes": class_names,
            "class_distribution": {str(k): int(v) for k, v in df["Label"].value_counts().items()},
        },
        "full_feature_models": full_metrics,
        "selected_feature_models": fs_metrics,
        "feature_importance": feature_ranking,
        "trained_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }

    bundle = {
        "label_encoder": label_encoder,
        "class_names": class_names,
        "feature_columns": FEATURE_COLUMNS,
        "selected_features": selected_features,
        "full_scaler": full_scaler,
        "full_models": full_models,
        "fs_scaler": fs_scaler,
        "fs_models": fs_models,
        "iso_forest": iso_forest,
        "benign_means": benign_means,
        "benign_stds": benign_stds,
        "feature_importance": feature_ranking,
    }

    joblib.dump(bundle, MODEL_BUNDLE_PATH)
    BENCHMARK_JSON_PATH.write_text(json.dumps(benchmark_report, indent=2), encoding="utf-8")
    return benchmark_report


class HybridInferenceEngine:
    """Thread-safe inference wrapper supporting Stacking Ensemble, base votes, and zero-day anomaly scoring."""

    def __init__(self) -> None:
        self.bundle: dict[str, Any] | None = None
        self.benchmark: dict[str, Any] | None = None

    def ensure_loaded(self) -> None:
        if self.bundle is not None and self.benchmark is not None:
            return
        if MODEL_BUNDLE_PATH.exists() and BENCHMARK_JSON_PATH.exists():
            self.bundle = joblib.load(MODEL_BUNDLE_PATH)
            self.benchmark = json.loads(BENCHMARK_JSON_PATH.read_text(encoding="utf-8"))
        else:
            self.benchmark = train_and_persist_models()
            self.bundle = joblib.load(MODEL_BUNDLE_PATH)

    def retrain(self, scale: float = 1.0) -> dict[str, Any]:
        self.benchmark = train_and_persist_models(scale=scale)
        self.bundle = joblib.load(MODEL_BUNDLE_PATH)
        return self.benchmark

    def predict_flow(self, flow: dict[str, float]) -> PredictionResult:
        self.ensure_loaded()
        assert self.bundle is not None

        row = np.array([[float(flow.get(col, 0.0)) for col in FEATURE_COLUMNS]], dtype=float)
        row = np.nan_to_num(row, nan=0.0, posinf=0.0, neginf=0.0)
        scaled = self.bundle["full_scaler"].transform(row)

        class_names: list[str] = self.bundle["class_names"]
        stacker = self.bundle["full_models"]["Stacking Ensemble"]
        probs = stacker.predict_proba(scaled)[0]
        pred_idx = int(np.argmax(probs))
        attack_class = class_names[pred_idx]
        confidence = float(probs[pred_idx])

        # Base model votes
        votes: dict[str, str] = {}
        for m_name, clf in self.bundle["full_models"].items():
            if m_name == "Stacking Ensemble":
                continue
            p = int(clf.predict(scaled)[0])
            votes[m_name] = class_names[p]

        # Isolation Forest anomaly score (decision_function > 0 means normal, < 0 means anomalous)
        raw_df = float(self.bundle["iso_forest"].decision_function(scaled)[0])
        # Map to 0..1 anomaly score where > 0.65 indicates strong anomaly
        anomaly_score = float(np.clip(0.5 - raw_df * 1.8, 0.0, 1.0))
        is_zero_day = attack_class == "BENIGN" and anomaly_score >= 0.68

        # Top contributing features via standardized deviation from benign baseline * global importance
        imp_map = {item["feature"]: item["importance"] for item in self.bundle["feature_importance"]}
        means = self.bundle["benign_means"]
        stds = self.bundle["benign_stds"]
        contributions = []
        for idx, col in enumerate(FEATURE_COLUMNS):
            val = float(row[0, idx])
            z = abs(val - float(means.get(col, 0.0))) / max(float(stds.get(col, 1.0)), 1e-5)
            score = min(z, 10.0) * float(imp_map.get(col, 0.01))
            contributions.append(
                {
                    "feature": col,
                    "value": round(val, 3),
                    "z_deviation": round(min(z, 99.9), 2),
                    "impact_score": round(score, 4),
                }
            )
        contributions.sort(key=lambda x: x["impact_score"], reverse=True)

        return PredictionResult(
            attack_class=attack_class,
            confidence=round(confidence, 4),
            anomaly_score=round(anomaly_score, 4),
            is_zero_day_anomaly=is_zero_day,
            probabilities={cls: round(float(p), 4) for cls, p in zip(class_names, probs)},
            top_contributing_features=contributions[:6],
            base_model_votes=votes,
        )

    def predict_batch(self, df_features: pd.DataFrame) -> list[dict[str, Any]]:
        self.ensure_loaded()
        assert self.bundle is not None

        X = df_features[FEATURE_COLUMNS].replace([np.inf, -np.inf], np.nan).fillna(0.0).values
        scaled = self.bundle["full_scaler"].transform(X)
        class_names: list[str] = self.bundle["class_names"]
        stacker = self.bundle["full_models"]["Stacking Ensemble"]

        probs_all = stacker.predict_proba(scaled)
        preds = np.argmax(probs_all, axis=1)
        raw_df = self.bundle["iso_forest"].decision_function(scaled)
        anom_scores = np.clip(0.5 - raw_df * 1.8, 0.0, 1.0)

        results: list[dict[str, Any]] = []
        for i in range(len(preds)):
            cls = class_names[int(preds[i])]
            conf = float(probs_all[i, int(preds[i])])
            anom = float(anom_scores[i])
            results.append(
                {
                    "row_index": i,
                    "predicted_class": cls,
                    "confidence": round(conf, 4),
                    "anomaly_score": round(anom, 4),
                    "is_zero_day_anomaly": bool(cls == "BENIGN" and anom >= 0.68),
                }
            )
        return results


inference_engine = HybridInferenceEngine()
