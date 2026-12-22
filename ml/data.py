"""Stream selected columns from the corrected public CICIDS2017 CSV archive."""
from collections import Counter, defaultdict
import csv
import io
import math
import random

from .features import FEATURES

DATASET_URL='https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip'
TRAIN_DAYS=('monday.csv','tuesday.csv','wednesday.csv','thursday.csv')
TEST_DAYS=('friday.csv',)
SEED=42
BENIGN_CAP=40_000
ATTACK_LABEL_CAP=15_000


def binary_label(label):
    return int(label.strip().upper()!='BENIGN')


def rows(archive,day,audit):
    """Return only finite, valid TCP/UDP/ICMP records; audit skipped rows."""
    audit.update(rows=0,invalid=0,unsupported_protocol=0,valid_by_label=Counter())
    with archive.open(day) as raw,io.TextIOWrapper(raw,encoding='utf-8-sig',newline='') as stream:
        reader=csv.reader(stream)
        header=[name.strip() for name in next(reader)]
        indexes=[header.index(name) for name in FEATURES];label_index=header.index('Label')
        for row in reader:
            audit['rows']+=1
            try:
                label=row[label_index].strip()
                features=tuple(float(row[index]) for index in indexes)
                if not label or any(not math.isfinite(v) for v in features) or any(v<0 for v in features[:-1]) or not -1<=features[-1]<=255:
                    raise ValueError('Invalid feature')
            except (ValueError,IndexError,OverflowError):
                audit['invalid']+=1;continue
            if features[0] not in (1,6,17):
                audit['unsupported_protocol']+=1;continue
            audit['valid_by_label'][label]+=1
            yield label,features


def training_sample(archive):
    """Deterministic per-day, per-label reservoir. Holdout days never enter fit."""
    audits=[];samples=[]
    for day_index,day in enumerate(TRAIN_DAYS):
        audit={'day':day};reservoir=defaultdict(list);rng=random.Random(SEED+day_index)
        for label,features in rows(archive,day,audit):
            cap=ATTACK_LABEL_CAP if binary_label(label) else BENIGN_CAP
            bucket=reservoir[label];seen=audit['valid_by_label'][label]
            if len(bucket)<cap:bucket.append(features)
            else:
                index=rng.randrange(seen)
                if index<cap:bucket[index]=features
        audit['sampled_by_label']={label:len(bucket) for label,bucket in sorted(reservoir.items())}
        for label,bucket in sorted(reservoir.items()):
            samples.extend((values,binary_label(label)) for values in bucket)
        audits.append(audit)
    return samples,audits
