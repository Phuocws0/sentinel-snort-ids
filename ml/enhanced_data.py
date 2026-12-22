"""Read corrected CSV per day, compute causal context before sampling."""
from array import array
from collections import Counter,defaultdict
from datetime import datetime
import csv,io,math,random
from .data import binary_label,SEED
from .enhanced_features import RAW_FEATURES,ENHANCED,derived_values,CompletedWindows

TRAIN=('monday.csv','tuesday.csv','wednesday.csv')
VALIDATION='thursday.csv'
TEST='friday.csv'
CAP_BENIGN=30_000
CAP_ATTACK=15_000


def read_day(archive,day):
    import numpy as np
    numeric=array('f');end=array('q');pair=array('I');ports=array('H');labels=array('H')
    pairs={};label_ids={};audit=dict(day=day,rows=0,invalid=0,unsupported_protocol=0,valid_by_label=Counter())
    with archive.open(day) as raw,io.TextIOWrapper(raw,encoding='utf-8-sig',newline='') as stream:
        reader=csv.reader(stream);header=[name.strip() for name in next(reader)]
        indices=[header.index(name) for name in RAW_FEATURES]
        li,si,di,pi,ti=[header.index(name) for name in ('Label','Src IP','Dst IP','Dst Port','Timestamp')]
        for row in reader:
            audit['rows']+=1
            try:
                label=row[li].strip();values=tuple(float(row[i]) for i in indices)
                if not label or any(not math.isfinite(v) or abs(v)>1e30 for v in values) or any(v<0 for i,v in enumerate(values) if i!=13) or not -1<=values[13]<=255:
                    raise ValueError('Invalid value')
                if values[0] not in (1,6,17):audit['unsupported_protocol']+=1;continue
                port=int(row[pi]);stamp=datetime.fromisoformat(row[ti]);elapsed=stamp-datetime(1970,1,1)
                if not 0<=port<=65535:raise ValueError('Invalid port')
                completion=(elapsed.days*86400+elapsed.seconds)*1_000_000+elapsed.microseconds+round(values[1])
                extra=derived_values(values)
            except (ValueError,IndexError,OverflowError):
                audit['invalid']+=1;continue
            numeric.extend(values+extra);end.append(completion);ports.append(port)
            key=(row[si],row[di],int(values[0]));pair.append(pairs.setdefault(key,len(pairs)))
            labels.append(label_ids.setdefault(label,len(label_ids)));audit['valid_by_label'][label]+=1
    raw_matrix=np.asarray(numeric,dtype=np.float32).reshape(-1,len(ENHANCED)-4)
    matrix=np.empty((len(raw_matrix),len(ENHANCED)),dtype=np.float32);matrix[:,:raw_matrix.shape[1]]=raw_matrix
    windows=CompletedWindows()
    for i in np.argsort(np.asarray(end),kind='stable'):
        matrix[i,-4:]=windows.observe(pair[i],end[i],ports[i])
    label_names=list(label_ids);codes=np.asarray(labels,dtype=np.uint16)
    targets=np.asarray([binary_label(label) for label in label_names],dtype=np.uint8)[codes]
    return matrix,targets,codes,label_names,audit


def sampled_indices(codes,label_names,day_index):
    import numpy as np
    rng=random.Random(SEED+day_index);selected=[]
    for i,label in enumerate(label_names):
        candidates=np.flatnonzero(codes==i).tolist()
        cap=CAP_ATTACK if binary_label(label) else CAP_BENIGN
        chosen=rng.sample(candidates,min(len(candidates),cap));selected.extend(chosen)
    return np.asarray(sorted(selected),dtype=np.int64)


def load_training(archive):
    import numpy as np
    samples=[];targets=[];audits=[]
    for index,day in enumerate(TRAIN):
        x,y,codes,names,audit=read_day(archive,day)
        selection=sampled_indices(codes,names,index)
        audit['sampled_by_label']={name:int((codes[selection]==i).sum()) for i,name in enumerate(names)}
        samples.append(x[selection]);targets.append(y[selection]);audits.append(audit)
        print(f'{day}: {len(y):,} valid, {len(selection):,} sampled',flush=True)
    return np.concatenate(samples),np.concatenate(targets),audits
