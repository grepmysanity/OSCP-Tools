"""Original generated business facts; application rules are not law/compliance."""
import json
import math
from decimal import Decimal
import sqlite3
from common import canonical, digest


def evaluate_risk(row, now):
    # Units: dollars/event times events/year, not dimensionless ordinal scores.
    if any(type(row.get(k)) not in (int,float) or not math.isfinite(row[k]) or row[k]<0 for k in ['loss_per_event','events_per_year']):
        raise ValueError('invalid annual-loss inputs')
    ale=row['loss_per_event']*row['events_per_year']
    acceptance='current delegated acceptance' if (row.get('risk_owner') and row.get('approver')==row.get('delegated_authority')
                 and type(row.get('expires')) is int and row['expires']>now) else 'needs authorized review'
    return {'annual_loss_estimate_usd':ale,'decision':acceptance,
            'lawful_processing':'not determined by this model','training_effectiveness':'not measured'}


class Assets:
    def __init__(self,path):
        self.db=sqlite3.connect(path)
        self.db.execute('CREATE TABLE asset(id TEXT PRIMARY KEY, owner TEXT, purpose TEXT, classification TEXT, retention_until INTEGER, hold INTEGER, recipient TEXT, state TEXT)')
        self.db.execute('INSERT INTO asset VALUES(?,?,?,?,?,?,?,?)',('A42','data-owner','teaching-only','restricted',100,0,None,'active'))
        self.db.commit()
    def row(self):
        keys=['id','owner','purpose','classification','retention_until','hold','recipient','state']
        value=self.db.execute('SELECT * FROM asset WHERE id=?',('A42',)).fetchone()
        return dict(zip(keys,value)) if value else None
    def transfer(self,actor,recipient,approved):
        row=self.row()
        if not row or row['state']!='active' or actor!=row['owner'] or not approved or recipient!='teaching-recipient':
            return 'denied'
        self.db.execute('UPDATE asset SET recipient=? WHERE id=?',(recipient,'A42'));self.db.commit();return 'approved transfer recorded'
    def set_hold(self,actor,hold):
        if actor!='legal-owner' or type(hold) is not bool:return 'denied'
        self.db.execute('UPDATE asset SET hold=? WHERE id=?',(int(hold),'A42'));self.db.commit();return 'hold updated'
    def dispose(self,actor,now):
        row=self.row()
        if not row or actor!=row['owner']:return 'denied'
        if row['hold']:return 'held'
        if now<row['retention_until']:return 'retention active'
        self.db.execute('DELETE FROM asset WHERE id=?',('A42',));self.db.commit();return 'application row removed'


def run(folder):
    folder.mkdir()
    risk={'loss_per_event':50000,'events_per_year':.2,'risk_owner':'business-owner','approver':'board-delegate',
          'delegated_authority':'board-delegate','expires':120,'control_cost_per_year':4000,
          'residual_events_per_year':.05,'assumptions':'original generated dollars and frequencies; no real organization'}
    accepted=evaluate_risk(risk,100);wrong=evaluate_risk(dict(risk,approver='technician'),100);expired=evaluate_risk(risk,121)
    benefit=float((Decimal(str(risk['events_per_year']))-Decimal(str(risk['residual_events_per_year'])))*Decimal(str(risk['loss_per_event']))-Decimal(str(risk['control_cost_per_year'])))
    assert accepted['annual_loss_estimate_usd']==10000 and benefit==3500
    assert wrong['decision']==expired['decision']=='needs authorized review'
    bad='rejected'
    try:evaluate_risk(dict(risk,events_per_year=-1),100)
    except ValueError:pass
    else:raise AssertionError('negative rate accepted')
    assets=Assets(folder/'assets.db');before=assets.row()
    try:
        cases={'wrong_owner':assets.transfer('custodian','teaching-recipient',True),
               'unapproved_recipient':assets.transfer('data-owner','outside-recipient',True),
               'approved_transfer':assets.transfer('data-owner','teaching-recipient',True),
               'early_disposal':assets.dispose('data-owner',99)}
        assert assets.set_hold('legal-owner',True)=='hold updated'
        cases['held_disposal']=assets.dispose('data-owner',101)
        assets.set_hold('legal-owner',False)
        cases['expired_authorized_disposal']=assets.dispose('data-owner',101)
        absent=assets.row() is None
        assert cases=={'wrong_owner':'denied','unapproved_recipient':'denied','approved_transfer':'approved transfer recorded',
                       'early_disposal':'retention active','held_disposal':'held','expired_authorized_disposal':'application row removed'} and absent
    finally:assets.db.close()
    data={'status':'passed','sqlite_version':sqlite3.sqlite_version,
          'risk':{'evidence_kind':'original arithmetic and delegated-authority model','inputs':risk,'current':accepted,
                  'wrong_approver':wrong,'expired':expired,'negative_rate':bad,'estimated_annual_net_benefit_usd':benefit},
          'asset':{'evidence_kind':'actual owned SQLite application transitions','before':before,'cases':cases,'row_absent':absent,'database_sha256':digest(folder/'assets.db')},
          'scope':'Generated facts only. Row deletion does not establish media sanitization, backup deletion, lawful processing, training effectiveness, supplier compliance or real risk acceptance.'}
    (folder/'governance-run.json').write_bytes(canonical(data));return data
