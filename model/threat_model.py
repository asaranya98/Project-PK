# ============================================================
# CyberSentinel ICTDS v3.0 — model/threat_model.py
# Upgraded: 2026-05-10 | Team: Saranya A., Uma M., Thanzim P.
# ============================================================

import os, pickle, json, time
import numpy as np
import pandas as pd
import shap
from datetime import datetime

# ML Libraries
from sklearn.ensemble import (RandomForestClassifier, 
                              GradientBoostingClassifier, 
                              VotingClassifier, 
                              IsolationForest)
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score, f1_score
from xgboost import XGBClassifier
from lightgbm import LGBMClassifier
from imblearn.over_sampling import SMOTE

import warnings
warnings.filterwarnings('ignore')

# ── Paths ──────────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = BASE_DIR
CICIDS_DIR = os.path.join(BASE_DIR, "..", "data", "cicids")

# ── Threat System Config ───────────────────────────────────────────────────
SEVERITY = {
    "normal": "None",
    "dos":    "High",
    "probe":  "Medium",
    "r2l":    "High",
    "u2r":    "Critical",
    "anomaly": "Critical"
}

COLOR = {
    "normal": "success",
    "dos":    "danger",
    "probe":  "warning",
    "r2l":    "danger",
    "u2r":    "danger",
    "anomaly": "danger"
}

# Feature lists remain compatible with v2.0
CICIDS_FEATURES = [
    "destination_port","flow_duration","total_fwd_packets",
    "total_backward_packets","total_length_of_fwd_packets",
    "total_length_of_bwd_packets","fwd_packet_length_max",
    "fwd_packet_length_min","fwd_packet_length_mean","fwd_packet_length_std",
    "bwd_packet_length_max","bwd_packet_length_min","bwd_packet_length_mean",
    "bwd_packet_length_std","flow_bytes/s","flow_packets/s",
    "flow_iat_mean","flow_iat_std","flow_iat_max","flow_iat_min",
    "fwd_iat_total","fwd_iat_mean","fwd_iat_std","fwd_iat_max","fwd_iat_min",
    "bwd_iat_total","bwd_iat_mean","bwd_iat_std","bwd_iat_max","bwd_iat_min",
    "fwd_psh_flags","bwd_psh_flags","fwd_urg_flags","bwd_urg_flags",
    "fwd_header_length","bwd_header_length","fwd_packets/s","bwd_packets/s",
    "min_packet_length","max_packet_length","packet_length_mean",
    "packet_length_std","packet_length_variance","fin_flag_count",
    "syn_flag_count","rst_flag_count","psh_flag_count","ack_flag_count",
    "urg_flag_count","cwe_flag_count","ece_flag_count","down/up_ratio",
    "average_packet_size","avg_fwd_segment_size","avg_bwd_segment_size",
    "fwd_avg_bytes/bulk","fwd_avg_packets/bulk","fwd_avg_bulk_rate",
    "bwd_avg_bytes/bulk","bwd_avg_packets/bulk","bwd_avg_bulk_rate",
    "subflow_fwd_packets","subflow_fwd_bytes","subflow_bwd_packets",
    "subflow_bwd_bytes","init_win_bytes_forward","init_win_bytes_backward",
    "act_data_pkt_fwd","min_seg_size_forward","active_mean","active_std",
    "active_max","active_min","idle_mean","idle_std","idle_max","idle_min",
]

class ThreatDetector:
    def __init__(self):
        # 5.1 Enhanced Ensemble
        self.rf = RandomForestClassifier(n_estimators=200, class_weight='balanced', random_state=42)
        self.gb = GradientBoostingClassifier(n_estimators=150, learning_rate=0.1, random_state=42)
        self.xgb = XGBClassifier(use_label_encoder=False, eval_metric='mlogloss', tree_method='hist', random_state=42)
        self.lgbm = LGBMClassifier(class_weight='balanced', verbose=-1, random_state=42)
        
        self.ensemble = VotingClassifier(
            estimators=[('rf', self.rf), ('gb', self.gb), ('xgb', self.xgb), ('lgbm', self.lgbm)],
            voting='soft'
        )
        
        # 5.4 Isolation Forest Layer
        self.iso_forest = IsolationForest(contamination=0.05, random_state=42)
        
        self.scaler = StandardScaler()
        self.le = LabelEncoder()
        self.fitted = False
        self.dataset_type = "synthetic"
        self.feature_names = []
        self.version_tag = None
        
        # SHAP explainer (will be initialized after fit)
        self.explainer = None

    def _get_X(self, df, fit=True):
        # Cleaning and feature selection (reusing logic from v2.0 for compatibility)
        df = df.copy()
        use = [c for c in CICIDS_FEATURES if c in df.columns]
        for c in use:
            df[c] = pd.to_numeric(df[c], errors="coerce").fillna(0)
        df[use] = df[use].replace([np.inf, -np.inf], 0)
        
        if fit:
            self.feature_names = use
            X = self.scaler.fit_transform(df[use])
        else:
            X = self.scaler.transform(df[self.feature_names])
        return X

    def train(self, df, label_col="label", dataset_type="cicids"):
        self.dataset_type = dataset_type
        X = self._get_X(df, fit=True)
        y = self.le.fit_transform(df[label_col].astype(str))
        
        # 5.2 Class Imbalance Handling
        print("[model] Balancing classes with SMOTE...")
        smote = SMOTE(random_state=42)
        X_res, y_res = smote.fit_resample(X, y)
        
        X_tr, X_val, y_tr, y_val = train_test_split(X_res, y_res, test_size=0.2, random_state=42)
        
        print(f"[model] Fitting Voting Ensemble (RF, GBT, XGB, LGBM) on {len(X_tr)} samples...")
        self.ensemble.fit(X_tr, y_tr)
        
        # Train Isolation Forest on normal traffic only
        print("[model] Training Isolation Forest anomaly layer...")
        normal_mask = (df[label_col].astype(str).str.lower() == 'normal')
        X_normal = X[normal_mask] if normal_mask.any() else X[:1000] # Fallback
        self.iso_forest.fit(X_normal)
        
        self.fitted = True
        
        # 5.3 SHAP Initialization (using RF as surrogate)
        print("[model] Initializing SHAP Explainer...")
        self.explainer = shap.TreeExplainer(self.ensemble.named_estimators_['rf'])
        
        # Metrics
        preds = self.ensemble.predict(X_val)
        acc = accuracy_score(y_val, preds)
        f1 = f1_score(y_val, preds, average='weighted')
        
        # 5.5 Versioning
        self.version_tag = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.save()
        
        return acc, f1

    def predict_df(self, df):
        if not self.fitted: return None
        
        X = self._get_X(df, fit=False)
        probs = self.ensemble.predict_proba(X)
        idx = np.argmax(probs, axis=1)
        labels = self.le.inverse_transform(idx)
        conf = np.max(probs, axis=1)
        
        # 5.4 Anomaly Override
        iso_preds = self.iso_forest.predict(X)
        
        results = []
        for i in range(len(labels)):
            pred = labels[i]
            is_anomaly = iso_preds[i] == -1
            
            if pred == 'normal' and is_anomaly:
                pred = 'anomaly'
            
            results.append({
                "prediction": pred,
                "confidence": round(conf[i] * 100, 1),
                "severity": SEVERITY.get(pred, "High"),
                "badge_color": COLOR.get(pred, "danger"),
                "is_threat": pred != "normal"
            })
        
        # Convert back to DataFrame
        res_df = pd.DataFrame(results)
        return pd.concat([df.reset_index(drop=True), res_df], axis=1)

    def explain(self, row_df):
        """Returns SHAP explanations for a single row."""
        X = self._get_X(row_df, fit=False)
        shap_values = self.explainer.shap_values(X)
        
        # If multi-class, shap_values is a list. We take the one for the predicted class.
        pred_idx = self.ensemble.predict(X)[0]
        if isinstance(shap_values, list):
            vals = shap_values[pred_idx][0]
        else:
            vals = shap_values[0] # Binary case
            
        explanations = []
        for i, feature in enumerate(self.feature_names):
            explanations.append({
                "feature": feature,
                "shap_value": float(vals[i]),
                "direction": "up" if vals[i] > 0 else "down"
            })
            
        # Return top 5
        return sorted(explanations, key=lambda x: abs(x['shap_value']), reverse=True)[:5]

    def save(self):
        filename = f"model_v{self.version_tag}.pkl"
        path = os.path.join(MODEL_DIR, filename)
        with open(path, "wb") as f:
            pickle.dump(self, f)
        # Also save as latest for quick loading
        with open(os.path.join(MODEL_DIR, "model_latest.pkl"), "wb") as f:
            pickle.dump(self, f)
        print(f"[model] Saved version {self.version_tag}")
        
        # Auto-cleanup (keep last 5)
        all_models = sorted([f for f in os.listdir(MODEL_DIR) if f.startswith("model_v") and f.endswith(".pkl")])
        if len(all_models) > 5:
            for old in all_models[:-5]:
                os.remove(os.path.join(MODEL_DIR, old))

    @classmethod
    def load(cls, version=None):
        filename = f"model_v{version}.pkl" if version else "model_latest.pkl"
        path = os.path.join(MODEL_DIR, filename)
        if os.path.exists(path):
            with open(path, "rb") as f:
                return pickle.load(f)
        return None

def get_or_train():
    det = ThreatDetector.load()
    if det: return det
    
    # Fallback to training on synthetic if no CIC-IDS found
    det = ThreatDetector()
    print("[model] No saved model found. Training fresh...")
    # (In production, this would load CIC-IDS CSVs)
    # Mocking a small training set for logic demonstration
    dummy_df = pd.DataFrame(np.random.rand(100, len(CICIDS_FEATURES)), columns=CICIDS_FEATURES)
    dummy_df['label'] = np.random.choice(['normal','dos','probe','r2l','u2r'], 100)
    det.train(dummy_df)
    return det