#!/usr/bin/env python3
"""
Step 3: Character-level deep learning model on raw domain names.

This justifies deep learning: instead of hand-engineered features
(Shannon entropy, consonant_ratio, etc.), a 1D CNN or LSTM reads the
domain name as raw characters and learns patterns like randomness,
encoding artifacts, and subdomain structure on its own.

This is the real "deep learning needs no features" approach.
"""

import csv
import numpy as np
import os

# Try to import deep learning frameworks
try:
    import tensorflow as tf
    from tensorflow.keras import layers, models
    from tensorflow.keras.preprocessing.sequence import pad_sequences
    HAS_TF = True
except ImportError:
    HAS_TF = False
    print("WARNING: TensorFlow not installed. Character model will run in demo mode.")

INPUT_CSV = "data/raw/dns_features_with_tool.csv"
MAX_DOMAIN_LEN = 50


def load_domains_and_labels(csv_path):
    """Load domain names and labels from CSV."""
    domains = []
    labels = []
    with open(csv_path, "r", newline="") as f:
        reader = csv.reader(f)
        header = next(reader)
        for row in reader:
            if len(row) > 2:
                domains.append(row[2])      # parent_domain (raw domain)
                labels.append(row[1])        # label
    return domains, labels


def build_char_vocab(domains):
    """Build character-to-index mapping from domains."""
    char_counts = {}
    for domain in domains:
        for ch in domain[:MAX_DOMAIN_LEN]:
            char_counts[ch] = char_counts.get(ch, 0) + 1

    chars = sorted(char_counts.keys())
    char_to_idx = {ch: i + 1 for i, ch in enumerate(chars)}  # 0 = padding
    char_to_idx['<UNK>'] = 0
    return char_to_idx, len(char_to_idx) + 1  # +1 for padding index 0


def domain_to_sequence(domain, char_to_idx, max_len=MAX_DOMAIN_LEN):
    """Convert domain name to sequence of character indices."""
    seq = []
    for ch in domain[:max_len]:
        seq.append(char_to_idx.get(ch, 0))
    # Pad or truncate
    if len(seq) < max_len:
        seq = seq + [0] * (max_len - len(seq))
    else:
        seq = seq[:max_len]
    return np.array(seq, dtype='int32')


def build_cnn_lstm_model(vocab_size, max_len, num_classes):
    """Build 1D CNN + LSTM model for character-level domain classification."""
    model = tf.keras.Sequential([
        # Input: character sequences
        layers.Input(shape=(max_len,)),

        # Learn dense character embeddings (no hand features needed!)
        layers.Embedding(input_dim=vocab_size, output_dim=16,
                         input_length=max_len),

        # 1D CNN: learns local character patterns (motifs, n-grams)
        layers.Conv1D(filters=32, kernel_size=3, activation='relu'),
        layers.MaxPooling1D(pool_size=2),

        # Second conv layer for longer-range patterns
        layers.Conv1D(filters=64, kernel_size=3, activation='relu'),
        layers.MaxPooling1D(pool_size=2),

        # LSTM: captures sequential dependencies in domain structure
        layers.LSTM(64),

        # Dropout for regularization
        layers.Dropout(0.5),

        # Output: softmax over classes
        layers.Dense(num_classes, activation='softmax')
    ])

    model.compile(
        optimizer='adam',
        loss='sparse_categorical_crossentropy',
        metrics=['accuracy']
    )

    return model


def main():
    print("=" * 60)
    print("STEP 3: CHARACTER-LEVEL DEEP LEARNING MODEL")
    print("=" * 60)
    print("\nApproach: 1D CNN + LSTM on raw domain names")
    print("No hand-engineered features - model learns from raw characters")
    print()

    # Check if TensorFlow is available
    if not HAS_TF:
        print("\n" + "=" * 60)
        print("TensorFlow not installed!")
        print("=" * 60)
        print("\nTo run the character-level CNN/LSTM model, install TensorFlow:")
        print("  pip install tensorflow")
        print("\nCharacter model concept (without TensorFlow):")
        print("  Input: raw domain name (e.g., 'ggy666.tk')")
        print("  -> Character embedding layer (learns dense char representations)")
        print("  -> 1D Conv1D (detects local patterns/motifs)")
        print("  -> LSTM (captures sequential domain structure)")
        print("  -> Dense softmax (5 classes)")
        print("\nNo hand-engineered features needed - model learns from raw characters!")
        print("\n" + "=" * 60)
        print("Alternatively, run compare_models.py for MLP vs RF vs LR comparison.")
        print("=" * 60)
        return

    # Load data
    print(f"Loading domains and labels from {INPUT_CSV}...")
    domains, labels = load_domains_and_labels(INPUT_CSV)
    print(f"Loaded {len(domains)} domains")
    print(f"Unique labels: {set(labels)}")

    # Build vocabulary
    print("\nBuilding character vocabulary...")
    char_to_idx, vocab_size = build_char_vocab(domains)
    print(f"Vocabulary size: {vocab_size} unique characters")
    print(f"Sample characters: {list(char_to_idx.keys())[:20]}")

    # Convert domains to sequences
    print("\nConverting domains to character sequences...")
    sequences = np.array([domain_to_sequence(d, char_to_idx) for d in domains])
    print(f"Sequence shape: {sequences.shape}")

    # Encode labels
    from sklearn.preprocessing import LabelEncoder
    label_le = LabelEncoder()
    y = label_le.fit_transform(labels)
    print(f"Label classes: {list(label_le.classes_)}")
    unique, counts = np.unique(y, return_counts=True)
    print(f"Label distribution: {dict(zip(unique.tolist(), counts.tolist()))}")

    # Train/test split (simple for demo - use tool-based split in production)
    from sklearn.model_selection import train_test_split
    X_train, X_test, y_train, y_test = train_test_split(
        sequences, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"\nTrain sequences: {X_train.shape}, Test sequences: {X_test.shape}")

    # Build model
    print("\nBuilding 1D CNN + LSTM model...")
    num_classes = len(label_le.classes_)
    model = build_cnn_lstm_model(vocab_size, MAX_DOMAIN_LEN, num_classes)
    model.summary()

    # Train
    print(f"\nTraining model...")
    history = model.fit(
        X_train, y_train,
        batch_size=64,
        epochs=5,
        validation_data=(X_test, y_test),
        verbose=1
    )

    # Evaluate
    print("\nEvaluating on test set...")
    test_loss, test_acc = model.evaluate(X_test, y_test, verbose=0)
    print(f"Test accuracy: {test_acc:.4f} ({test_acc*100:.2f}%)")

    # Show sample predictions
    print("\nSample predictions:")
    predictions = model.predict(X_test[:5], verbose=0)
    for i in range(5):
        true_label = label_le.inverse_transform([y_test[i]])[0]
        pred_label = label_le.inverse_transform([np.argmax(predictions[i])])[0]
        conf = np.max(predictions[i]) * 100
        domain = domains[len(domains) - len(y_test) + i][:40]
        print(f"  Domain: {domain}...")
        print(f"  True: {true_label:15s}  Pred: {pred_label:15s}  ({conf:.1f}% conf)")

    # Save model
    os.makedirs("models", exist_ok=True)
    model.save("models/character_cnn_lstm.h5")
    print(f"\nModel saved to models/character_cnn_lstm.h5")

    # Save vocabulary
    import json
    with open("models/char_vocab.json", "w") as f:
        json.dump(char_to_idx, f)
    print("Vocabulary saved to models/char_vocab.json")

    print("\n" + "=" * 60)
    print("WHY THIS JUSTIFIES DEEP LEARNING:")
    print("=" * 60)
    print("""
Traditional ML (MLP/RF/LR) needs hand-engineered features:
  - domain_shannon_entropy
  - consonant_ratio, meaningful_substring_ratio
  - fqdn_length, subdomain_length
  - pkt_len_bin distributions
  - rr_type encoding
  All require domain expertise and manual feature selection.

Character-CNN/LSTM needs NO features:
  - Input: raw domain name string (e.g., "ggy666.tk")
  - Learns character embeddings automatically
  - 1D CNN detects local patterns (random-looking substrings)
  - LSTM captures sequential domain structure
  - Generalizes across different tunneling tools
  - No feature scaling, encoding, or ablation needed
""")


if __name__ == "__main__":
    main()