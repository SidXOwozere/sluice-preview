"""Follow admitted local Git commits through the existing read-only assessment."""
from functools import lru_cache
from threading import Event, Lock, Thread

from p4.workflow import latest
from p52 import sources


def revisions(root, baseline, head):
    if not all(sources.COMMIT_SHA.fullmatch(sha) for sha in (baseline, head)):
        raise ValueError('The saved or current Git revision could not be verified.')
    if baseline == head:
        return []
    try:
        sources.git(root, 'merge-base', '--is-ancestor', baseline, head, limit=256)
    except ValueError as exc:
        raise ValueError('Could not establish that local history extends this series. Start a fresh assessment for the current branch.') from exc
    history = sources.git(root, 'rev-list', '--reverse', '--topo-order', baseline+'..'+head, limit=16_384)
    commits = history.decode('ascii').splitlines()
    if not commits or commits[-1]!=head or any(not sources.COMMIT_SHA.fullmatch(sha) for sha in commits):
        raise ValueError('The pending Git history could not be verified.')
    return commits


def reading(model):
    board = model.get('decision_dashboard') or {}
    health = model.get('health') or {}
    result = dict(commit=model['source_revision'],recommendation=board.get('recommendation'),
                  areas=[{key:area[key] for key in ('name','state','color')} for area in board.get('areas',[])],
                  counts=health.get('counts',{}))
    coverage = model.get('assurance')
    if coverage:
        result['assurance'] = {key:coverage[key] for key in ('passed','required','hold','policy_sha256')}
    return result


class CommitMonitor:
    def __init__(self, health):
        self.health = health
        self.store = health.store
        self.stop = Event()
        self.wake = Event()
        self.lock = Lock()
        self.progress = {}
        self.saved_reading = lru_cache(maxsize=40)(self.project_reading)
        self.following = {meta['id'] for meta in self.store.list() if (meta.get('commit_watch') or {}).get('enabled')}
        self.thread = Thread(target=self.run,name='commit-measurement',daemon=True)

    def start(self):
        self.thread.start()

    def close(self):
        self.stop.set()
        self.wake.set()
        if self.thread.is_alive():
            self.thread.join()

    def source(self, meta, state):
        if (meta.get('format_version')!='standalone-alpha/1' or not meta.get('has_report') or
                'committed source' not in state['owner_view']['scope']):
            raise ValueError('Commit tracking requires an existing local Git assessment.')
        root = self.health.review_source(meta,state)
        if not (root/'.git').is_dir() or (root/'.git').is_symlink():
            raise ValueError('The original standalone Git repository is unavailable.')
        return root

    def series(self, ident):
        return [meta for meta in reversed(self.store.list())
                if meta.get('has_report') and (meta['id']==ident or meta.get('commit_series')==ident)]

    def project_reading(self, ident, journal_stamp):
        state = latest(self.store.path(ident)/'journal')
        return reading(self.health.project(self.store.get(ident),state))

    def toggle(self, meta, state, enabled):
        ident = meta.get('commit_series') or meta['id']
        origin = self.store.get(ident)
        baseline = state if ident==meta['id'] else latest(self.store.path(ident)/'journal')
        if enabled:
            self.source(origin,baseline)
        elif not origin.get('commit_watch'):
            raise ValueError('This assessment is not following commits.')
        with self.lock:
            current = self.store.get(ident).get('commit_watch') or {}
            watch = dict(enabled=enabled,tip=current.get('tip',baseline['owner_view']['source']))
            self.store.update(ident,commit_watch=watch)
            if enabled:
                self.following.add(ident)
            else:
                self.following.discard(ident)
        self.wake.set()
        return self.status(meta['id'])

    def status(self, ident):
        meta = self.store.get(ident)
        origin = meta.get('commit_series') or ident
        watch = self.store.get(origin).get('commit_watch') or {}
        try:
            self.source(meta,latest(self.store.path(ident)/'journal'))
            can_follow = True
        except (OSError,ValueError,KeyError):
            can_follow = False
        eligible = can_follow or bool(watch)
        history = self.series(origin) if watch else [meta]
        newest = history[-1]['id'] if history else ident
        rows = []
        for entry in history[-20:] if eligible else []:
            journal = self.store.path(entry['id'])/'journal'
            # Rapid appends can share a filesystem timestamp. Each receipt adds one file.
            stamp = (journal.stat().st_mtime_ns, sum(1 for _ in journal.glob('*.json')))
            summary = self.saved_reading(entry['id'],stamp)
            rows.append(dict(id=entry['id'],at=entry['created_at'],**summary))
        with self.lock:
            measuring = self.progress.get(origin)
        enabled = watch.get('enabled',False)
        if not can_follow and watch:
            status, detail = 'blocked', 'The local checkout is unavailable. Saved assessments are still available.'
        elif watch.get('error') and enabled:
            status, detail = 'blocked', watch['error']
        elif measuring and enabled:
            status, detail = 'scanning', measuring
        elif enabled:
            status, detail = 'tracking', 'Following new local commits. Each result is saved separately.'
        else:
            status, detail = 'off', 'Follow commits to assess new revisions automatically.'
        return dict(eligible=eligible,can_follow=can_follow,enabled=enabled,latest_case=newest,status=status,
                    detail=detail,rows=rows,total=len(history) if eligible else 0)

    def update(self, ident, watch, **changes):
        with self.lock:
            if self.store.get(ident).get('commit_watch') == watch:
                self.store.update(ident,commit_watch=dict(watch,**changes))

    def assess(self, origin, watch):
        ident = origin['id']
        state = latest(self.store.path(ident)/'journal')
        root = self.source(origin,state)
        head = sources.git(root,'rev-parse','--verify','HEAD^{commit}',limit=256).decode().strip()
        commits = revisions(root,watch['tip'],head)
        history = self.series(ident)
        pending = {entry['tracked_commit'] for entry in history if entry.get('tracked_base')==watch['tip']}
        if pending.difference(commits):
            raise ValueError('Local history lost a commit already assessed in this series. Start a fresh assessment for the current branch.')
        if not commits:
            return
        assessed = {entry.get('tracked_commit') for entry in history}
        parent = history[-1]['id']
        view = state['owner_view']
        for commit in commits:
            if self.stop.is_set() or self.store.get(ident).get('commit_watch')!=watch:
                return
            if commit in assessed:
                continue
            with self.lock:
                self.progress[ident] = 'Assessing '+commit[:12]+'…'
            case = self.health.create(dict(project=origin['project'],objective=state['request'],purpose=origin.get('purpose'),
                assessment_type=view['assessment_type'],request_workflow=bool(view.get('request_workflow'))),
                previous_case=parent,commit=commit,commit_series=ident,commit_base=watch['tip'])
            parent = case['id']
        self.update(ident,watch,tip=head)

    def run(self):
        while not self.stop.is_set():
            with self.lock:
                following = tuple(self.following)
            for ident in following:
                if self.stop.is_set():
                    break
                case = self.store.get(ident)
                watch = case.get('commit_watch') or {}
                if not watch.get('enabled') or watch.get('error'):
                    continue
                try:
                    self.assess(case,watch)
                except (OSError,ValueError,KeyError,RuntimeError) as exc:
                    self.update(case['id'],watch,error=str(exc)[:240] or 'Commit assessment was interrupted.')
                finally:
                    with self.lock:
                        self.progress.pop(case['id'],None)
            self.wake.wait(2 if following else None)
            self.wake.clear()
