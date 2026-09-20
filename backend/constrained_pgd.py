"""
constrained_pgd.py -- cost-constrained PGD against PhishGuard's PhishingNet.

Question: how much of the model's phishing detection survives when the
attacker can only edit the features they can realistically control?

Run from the backend/ folder (where model/ lives):
    python constrained_pgd.py --csv data/phishing_dataset.csv

Attacker model
  Each feature has a cost. An attacker with budget b can edit exactly the
  features with cost <= b, over their full observed range. Sweeping b gives a
  family of attackers from "URL string only" to "everything" (the usual
  unconstrained feature-space attack).

Metric
  Recall on phishing test samples (fraction still flagged as phishing) under
  each attacker, plus the evasion rate among samples the model caught cleanly.
  Rounding discrete features back to valid values weakens the attack, so the
  numbers are lower bounds on attacker success.
"""
import argparse
import sys
import os

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from sklearn.model_selection import train_test_split

PHISH = 1  # label value meaning "phishing" (0 = legitimate, 1 = phishing)

# --- Attacker cost per feature (mapped to feature_columns.pkl) -------------
# 0 = attacker sets it by writing the URL string
# 1 = cheap infrastructure (obtaining a TLS certificate)
# 2 = web page content & landing page setup (forms, anchors, scripts)
# 3 = expensive (aged domain / WHOIS history, Alexa ranking, Google index)
COSTS = {
    # Tier 0: URL string syntax (10 features)
    "UsingIP": 0,
    "LongURL": 0,
    "ShortURL": 0,
    "Symbol@": 0,
    "Redirecting//": 0,
    "PrefixSuffix-": 0,
    "SubDomains": 0,
    "NonStdPort": 0,
    "HTTPSDomainURL": 0,
    "AbnormalURL": 0,

    # Tier 1: Cheap infrastructure / TLS Certificate (1 feature)
    "HTTPS": 1,

    # Tier 2: Attacker-controlled page content & server behavior (11 features)
    "Favicon": 2,
    "RequestURL": 2,
    "AnchorURL": 2,
    "LinksInScriptTags": 2,
    "ServerFormHandler": 2,
    "InfoEmail": 2,
    "WebsiteForwarding": 2,
    "StatusBarCust": 2,
    "DisableRightClick": 2,
    "UsingPopupWindow": 2,
    "IframeRedirection": 2,

    # Tier 3: External authority, domain age, reputation, blacklist history (7 features)
    "DomainRegLen": 3,
    "AgeofDomain": 3,
    "DNSRecording": 3,
    "WebsiteTraffic": 3,
    "PageRank": 3,
    "GoogleIndex": 3,
    "LinksPointingToPage": 3,
    "StatsReport": 3,
}

# The 3-budget threat model requested for the SOP evaluation:
BUDGETS = {
    "URL string only": 0,
    "+ TLS certificate": 1,
    "+ domain age (all)": 3
}

# Extended 4-budget hierarchy (distinguishing page content):
BUDGETS_EXTENDED = {
    "URL string only": 0,
    "+ TLS certificate": 1,
    "+ Web page content": 2,
    "+ domain age (all)": 3
}


class PhishingNet(nn.Module):
    """Architecture identical to train.py (2 output logits)."""
    def __init__(self, input_dim):
        super().__init__()
        self.fc1 = nn.Linear(input_dim, 128)
        self.fc2 = nn.Linear(128, 64)
        self.fc3 = nn.Linear(64, 32)
        self.fc4 = nn.Linear(32, 2)
        self.dropout = nn.Dropout(0.4)
        self.relu = nn.ReLU()
        self.batch_norm1 = nn.BatchNorm1d(128)
        self.batch_norm2 = nn.BatchNorm1d(64)
        self.batch_norm3 = nn.BatchNorm1d(32)

    def forward(self, x):
        x = self.dropout(self.relu(self.batch_norm1(self.fc1(x))))
        x = self.dropout(self.relu(self.batch_norm2(self.fc2(x))))
        x = self.dropout(self.relu(self.batch_norm3(self.fc3(x))))
        return self.fc4(x)


def pgd_evade(logits_fn, x, editable, lo, hi, discrete, steps=100):
    """Push samples toward the 'legitimate' class (0), editing only `editable`
    features, staying inside the observed range [lo, hi]."""
    alpha = (hi - lo) / 10.0
    target = torch.zeros(len(x), dtype=torch.long)  # class 0 = legitimate
    ce = nn.CrossEntropyLoss(reduction="none")
    x_adv = x.clone()
    best_x = x.clone()
    best_loss = torch.full((len(x),), float("inf"))

    for _ in range(steps):
        x_adv.requires_grad_(True)
        losses = ce(logits_fn(x_adv), target)
        loss = losses.sum()
        (grad,) = torch.autograd.grad(loss, x_adv)
        with torch.no_grad():
            x_adv = x_adv - alpha * grad.sign() * editable
            x_adv = torch.max(torch.min(x_adv, hi), lo)

            # Project to valid discrete values and evaluate
            x_disc = torch.where(discrete, torch.round(x_adv), x_adv)
            x_disc = torch.max(torch.min(x_disc, hi), lo)
            x_disc = torch.where(editable.bool(), x_disc, x)
            disc_loss = ce(logits_fn(x_disc), target)
            improved = disc_loss < best_loss
            best_loss = torch.where(improved, disc_loss, best_loss)
            best_x = torch.where(improved.unsqueeze(1), x_disc, best_x)

    return best_x.detach()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default="data/phishing_dataset.csv")
    ap.add_argument("--steps", type=int, default=100)
    args = ap.parse_args()

    model_dir = "model" if os.path.exists("model/feature_columns.pkl") else "backend/model"
    cols = joblib.load(os.path.join(model_dir, "feature_columns.pkl"))
    scaler = joblib.load(os.path.join(model_dir, "scaler.pkl"))

    # CHECK 1: cost table must cover every column the model was trained on.
    missing = [c for c in cols if c not in COSTS]
    if missing:
        print("These trained features have no cost assigned:\n ", missing)
        print("\nAll trained features:\n ", cols)
        print("\nEdit COSTS at the top of this file, then re-run.")
        sys.exit(1)

    csv_path = args.csv
    if not os.path.exists(csv_path):
        if os.path.exists(os.path.join("backend", csv_path)):
            csv_path = os.path.join("backend", csv_path)
        elif os.path.exists(os.path.join("..", csv_path)):
            csv_path = os.path.join("..", csv_path)

    df = pd.read_csv(csv_path)
    X = df[cols].values.astype(np.float32)

    # Label mapping: in UCI dataset, -1 is phishing, 1 is legitimate.
    # Map to: 0 = legitimate, 1 = phishing.
    y = np.where(df["class"].values == -1, 1, 0)

    # Same split as train.py so we attack the genuine held-out test set.
    _, X_test, _, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

    model = PhishingNet(len(cols))
    model_path = os.path.join(model_dir, "phishing_model.pt")
    model.load_state_dict(torch.load(model_path, weights_only=True))
    model.eval()

    mean = torch.tensor(scaler.mean_, dtype=torch.float32)
    scale = torch.tensor(scaler.scale_, dtype=torch.float32)
    logits_fn = lambda x_raw: model((x_raw - mean) / scale)

    lo = torch.tensor(X.min(0))
    hi = torch.tensor(X.max(0))
    discrete = torch.tensor(np.all(X == np.round(X), axis=0))
    cost = np.array([COSTS[c] for c in cols])

    xt = torch.tensor(X_test)
    with torch.no_grad():
        pred = logits_fn(xt).argmax(1).numpy()

    # CHECK 2: label direction and sanity of the clean model.
    print(f"Test size: {len(y_test)}, phishing (label {PHISH}): {(y_test == PHISH).sum()}")
    print(f"Clean accuracy: {(pred == y_test).mean():.4f}")
    is_ph = y_test == PHISH
    clean_recall = (pred[is_ph] == PHISH).mean()
    print(f"Clean recall on phishing: {clean_recall:.4f}")
    if clean_recall < 0.5:
        print("WARNING: very low recall on 'phishing'. train.py maps -1 -> 0 and "
              "1 -> 1 as legit/phish; if your CSV uses 1 = legitimate, the labels "
              "are inverted. Check before trusting anything below.")

    xp = xt[torch.tensor(is_ph)]
    caught = torch.tensor(pred[is_ph] == PHISH)

    print("\n" + "=" * 80)
    print("PRIMARY EVALUATION TABLE (SOP / THESIS 3-BUDGET THREAT MODEL)")
    print("=" * 80)
    rows = []
    for name, b in BUDGETS.items():
        editable = torch.tensor((cost <= b).astype(np.float32))
        x_adv = pgd_evade(logits_fn, xp, editable, lo, hi, discrete, steps=args.steps)
        with torch.no_grad():
            p_adv = logits_fn(x_adv).argmax(1)
        recall = (p_adv == PHISH).float().mean().item()
        evaded = ((p_adv != PHISH) & caught).float().sum().item() / max(caught.sum().item(), 1)
        n_edit = int(editable.sum().item())
        rows.append((name, n_edit, recall, evaded))
        print(f"{name:24s} editable features: {n_edit:2d}  "
              f"recall under attack: {recall:.3f}  evasion of caught samples: {evaded:.3f}")

    out = pd.DataFrame(rows, columns=["attacker", "editable_features",
                                      "phishing_recall_under_attack", "evasion_rate"])
    out.insert(1, "clean_recall", clean_recall)
    out.to_csv("pgd_results.csv", index=False)
    print("\nSaved pgd_results.csv")

    print("\n" + "=" * 80)
    print("EXTENDED EVALUATION TABLE (INCLUDING WEB PAGE CONTENT TIER)")
    print("=" * 80)
    ext_rows = []
    for name, b in BUDGETS_EXTENDED.items():
        editable = torch.tensor((cost <= b).astype(np.float32))
        x_adv = pgd_evade(logits_fn, xp, editable, lo, hi, discrete, steps=args.steps)
        with torch.no_grad():
            p_adv = logits_fn(x_adv).argmax(1)
        recall = (p_adv == PHISH).float().mean().item()
        evaded = ((p_adv != PHISH) & caught).float().sum().item() / max(caught.sum().item(), 1)
        n_edit = int(editable.sum().item())
        ext_rows.append((name, n_edit, recall, evaded))
        print(f"{name:24s} editable features: {n_edit:2d}  "
              f"recall under attack: {recall:.3f}  evasion of caught samples: {evaded:.3f}")

    ext_out = pd.DataFrame(ext_rows, columns=["attacker", "editable_features",
                                              "phishing_recall_under_attack", "evasion_rate"])
    ext_out.insert(1, "clean_recall", clean_recall)
    ext_out.to_csv("pgd_results_extended.csv", index=False)
    print("Saved pgd_results_extended.csv\n")


if __name__ == "__main__":
    main()
