"""Aggregate confusion counts without any ML dependency."""


def confusion_metrics(tp,fp,tn,fn):
    def ratio(a,b):return a/b if b else None
    return dict(n=tp+fp+tn+fn,tp=tp,fp=fp,tn=tn,fn=fn,precision=ratio(tp,tp+fp),
                recall=ratio(tp,tp+fn),f1=ratio(2*tp,2*tp+fp+fn),fpr=ratio(fp,fp+tn),
                accuracy=ratio(tp+tn,tp+fp+tn+fn))


def public_metrics(counts):
    tp=sum(r['predicted_attack'] for r in counts if r['actual']==1)
    fp=sum(r['predicted_attack'] for r in counts if r['actual']==0)
    tn=sum(r['predicted_benign'] for r in counts if r['actual']==0)
    fn=sum(r['predicted_benign'] for r in counts if r['actual']==1)
    return confusion_metrics(tp,fp,tn,fn)
