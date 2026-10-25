"""
DNS Tunneling Detection - Model Training Script
Trains Random Forest and XGBoost classifiers on DNS features.
"""

import sys
import os
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent / 'Projet-Work' / 'src'))

import pandas as pd
import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, classification_report, confusion_matrix
)
from sklearn.preprocessing import LabelEncoder
import xgboost as xgb


class RFModel:
    """Random Forest Classifier for DNS Tunneling Detection"""
    
    def __init__(self, n_estimators=200, max_depth=20, random_state=42, n_jobs=-1):
        self.model = RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            class_weight='balanced',
            random_state=random_state,
            n_jobs=n_jobs
        )
        self.label_encoder = LabelEncoder()
        self.feature_names = None
        self.is_trained = False
    
    def train(self, df, target_col='label', test_size=0.2):
        X = df.drop(columns=[target_col])
        y = df[target_col]
        self.feature_names = list(X.columns)
        
        if y.dtype == 'object':
            y = self.label_encoder.fit_transform(y)
        else:
            self.label_encoder.fit(y)
        
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=42, stratify=y
        )
        
        print(f'Training Random Forest on {X_train.shape[0]} samples...')
        self.model.fit(X_train, y_train)
        self.is_trained = True
        
        y_pred = self.model.predict(X_test)
        y_proba = self.model.predict_proba(X_test)
        
        metrics = self._calculate_metrics(y_test, y_pred, y_proba)
        self._print_metrics(metrics)
        return metrics
    
    def _calculate_metrics(self, y_true, y_pred, y_proba):
        return {
            'accuracy': accuracy_score(y_true, y_pred),
            'precision_macro': precision_score(y_true, y_pred, average='macro', zero_division=0),
            'recall_macro': recall_score(y_true, y_pred, average='macro', zero_division=0),
            'f1_macro': f1_score(y_true, y_pred, average='macro', zero_division=0),
            'f1_weighted': f1_score(y_true, y_pred, average='weighted', zero_division=0),
            'classification_report': classification_report(y_true, y_pred, zero_division=0),
            'confusion_matrix': confusion_matrix(y_true, y_pred)
        }
    
    def _print_metrics(self, metrics):
        print(f'  Accuracy:  {metrics["accuracy"]:.4f}')
        print(f'  Precision: {metrics["precision_macro"]:.4f}')
        print(f'  Recall:    {metrics["recall_macro"]:.4f}')
        print(f'  F1 (macro): {metrics["f1_macro"]:.4f}')
        print(f'  F1 (weighted): {metrics["f1_weighted"]:.4f}')
        print(f'\n{metrics["classification_report"]}')
    
    def predict(self, X):
        if not self.is_trained:
            raise ValueError('Model must be trained first')
        preds = self.model.predict(X)
        return self.label_encoder.inverse_transform(preds)
    
    def predict_proba(self, X):
        if not self.is_trained:
            raise ValueError('Model must be trained first')
        return self.model.predict_proba(X)
    
    def save(self, filepath):
        if not self.is_trained:
            raise ValueError('Model must be trained first')
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        joblib.dump({
            'model': self.model,
            'label_encoder': self.label_encoder,
            'feature_names': self.feature_names
        }, filepath)
        print(f'Model saved to {filepath}')
    
    @classmethod
    def load(cls, filepath):
        data = joblib.load(filepath)
        instance = cls()
        instance.model = data['model']
        instance.label_encoder = data['label_encoder']
        instance.feature_names = data['feature_names']
        instance.is_trained = True
        return instance


class XGBoostModel:
    """XGBoost Classifier for DNS Tunneling Detection"""
    
    def __init__(self, n_estimators=200, max_depth=10, learning_rate=0.1, 
                 random_state=42, n_jobs=-1, **kwargs):
        self.params = {
            'n_estimators': n_estimators,
            'max_depth': max_depth,
            'learning_rate': learning_rate,
            'random_state': random_state,
            'n_jobs': n_jobs,
            'objective': 'multi:softprob',
            'eval_metric': 'mlogloss',
            **kwargs
        }
        self.model = None
        self.label_encoder = LabelEncoder()
        self.feature_names = None
        self.is_trained = False
    
    def train(self, df, target_col='label', test_size=0.2, tune_hyperparams=False):
        X = df.drop(columns=[target_col])
        y = df[target_col]
        self.feature_names = list(X.columns)
        
        if y.dtype == 'object':
            y = self.label_encoder.fit_transform(y)
        else:
            self.label_encoder.fit(y)
        
        n_classes = len(self.label_encoder.classes_)
        self.params['num_class'] = n_classes
        
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=42, stratify=y
        )
        
        dtrain = xgb.DMatrix(X_train, label=y_train, feature_names=self.feature_names)
        dtest = xgb.DMatrix(X_test, label=y_test, feature_names=self.feature_names)
        
        if tune_hyperparams:
            print('Tuning hyperparameters... (this may take a while)')
            self.model = self._tune_hyperparams(dtrain, dtest)
        else:
            print(f'Training XGBoost on {X_train.shape[0]} samples...')
            self.model = xgb.train(
                self.params,
                dtrain,
                num_boost_round=self.params['n_estimators'],
                evals=[(dtrain, 'train'), (dtest, 'test')],
                early_stopping_rounds=20,
                verbose_eval=50
            )
        
        self.is_trained = True
        
        y_pred = self.model.predict(dtest).argmax(axis=1)
        y_proba = self.model.predict(dtest)
        
        metrics = self._calculate_metrics(y_test, y_pred, y_proba)
        self._print_metrics(metrics)
        return metrics
    
    def _tune_hyperparams(self, dtrain, dtest):
        cv_results = xgb.cv(
            self.params,
            dtrain,
            num_boost_round=500,
            nfold=3,
            early_stopping_rounds=20,
            verbose_eval=50
        )
        best_rounds = len(cv_results)
        print(f'Best rounds from CV: {best_rounds}')
        self.params['n_estimators'] = best_rounds
        return xgb.train(
            self.params,
            dtrain,
            num_boost_round=best_rounds,
            evals=[(dtrain, 'train'), (dtest, 'test')],
            verbose_eval=50
        )
    
    def _calculate_metrics(self, y_true, y_pred, y_proba):
        return {
            'accuracy': accuracy_score(y_true, y_pred),
            'precision_macro': precision_score(y_true, y_pred, average='macro', zero_division=0),
            'recall_macro': recall_score(y_true, y_pred, average='macro', zero_division=0),
            'f1_macro': f1_score(y_true, y_pred, average='macro', zero_division=0),
            'f1_weighted': f1_score(y_true, y_pred, average='weighted', zero_division=0),
            'classification_report': classification_report(y_true, y_pred, zero_division=0),
            'confusion_matrix': confusion_matrix(y_true, y_pred)
        }
    
    def _print_metrics(self, metrics):
        print(f'  Accuracy:  {metrics["accuracy"]:.4f}')
        print(f'  Precision: {metrics["precision_macro"]:.4f}')
        print(f'  Recall:    {metrics["recall_macro"]:.4f}')
        print(f'  F1 (macro): {metrics["f1_macro"]:.4f}')
        print(f'  F1 (weighted): {metrics["f1_weighted"]:.4f}')
        print(f'\n{metrics["classification_report"]}')
    
    def predict(self, X):
        if not self.is_trained:
            raise ValueError('Model must be trained first')
        dmatrix = xgb.DMatrix(X, feature_names=self.feature_names)
        preds = self.model.predict(dmatrix).argmax(axis=1)
        return self.label_encoder.inverse_transform(preds)
    
    def predict_proba(self, X):
        if not self.is_trained:
            raise ValueError('Model must be trained first')
        dmatrix = xgb.DMatrix(X, feature_names=self.feature_names)
        return self.model.predict(dmatrix)
    
    def save(self, filepath):
        if not self.is_trained:
            raise ValueError('Model must be trained first')
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        joblib.dump({
            'model': self.model,
            'label_encoder': self.label_encoder,
            'feature_names': self.feature_names,
            'params': self.params
        }, filepath)
        print(f'Model saved to {filepath}')
    
    @classmethod
    def load(cls, filepath):
        data = joblib.load(filepath)
        instance = cls()
        instance.model = data['model']
        instance.label_encoder = data['label_encoder']
        instance.feature_names = data['feature_names']
        instance.params = data.get('params', {})
        instance.is_trained = True
        return instance


def load_data(data_path=None):
    if data_path is None:
        possible_paths = [
            Path(__file__).parent / 'dns_features_ready.csv',
            Path(__file__).parent.parent / 'Projet-Work' / 'dataset_features&details' / 'dns_features.csv',
            Path(__file__).parent / 'data' / 'processed' / 'dns_features.csv',
        ]
        for path in possible_paths:
            if path.exists():
                data_path = path
                break
        else:
            raise FileNotFoundError('Could not find dns_features.csv')
    
    print(f'Loading data from {data_path}...')
    df = pd.read_csv(data_path)
    print(f'  Shape: {df.shape}')
    print(f'  Columns: {list(df.columns)}')
    print(f'  Label distribution:\n{df["label"].value_counts()}')
    return df


def main():
    print('=' * 60)
    print('DNS Tunneling Detection - Model Training')
    print('=' * 60)
    
    df = load_data()
    
    models_dir = Path(__file__).parent / 'models'
    models_dir.mkdir(exist_ok=True)
    
    print('\n' + '=' * 60)
    print('Training Random Forest...')
    print('=' * 60)
    rf = RFModel(n_estimators=200, max_depth=20)
    rf_metrics = rf.train(df)
    rf.save(models_dir / 'rf_model.pkl')
    
    print('\n' + '=' * 60)
    print('Training XGBoost...')
    print('=' * 60)
    xgb_model = XGBoostModel(n_estimators=200, max_depth=10, learning_rate=0.1)
    xgb_metrics = xgb_model.train(df, tune_hyperparams=False)
    xgb_model.save(models_dir / 'xgb_model.pkl')
    
    print('\n' + '=' * 60)
    print('FINAL RESULTS')
    print('=' * 60)
    print(f'Random Forest  - Acc: {rf_metrics["accuracy"]:.4f}, F1: {rf_metrics["f1_macro"]:.4f}')
    print(f'XGBoost        - Acc: {xgb_metrics["accuracy"]:.4f}, F1: {xgb_metrics["f1_macro"]:.4f}')
    print('=' * 60)
    print(f'Models saved to: {models_dir}')


if __name__ == '__main__':
    main()