"""In-process, terminal-only progress. No history, filenames or second file walk."""
import itertools
import shutil
import sys
import threading
import time


def duration(seconds):
    m,s=divmod(max(0,round(seconds)),60)
    return f"{m:02d}:{s:02d}" if m<60 else f"{m//60}:{m%60:02d}:{s:02d}"


class Monitor:
    """Estimated remaining work = current work plus all remaining enabled stages.

    Initial costs are rough planning weights, including package manager latency.
    They never control inspection limits, timeouts, coverage or exit codes.
    """
    def __init__(self, *, live=False, deep=False, full=False, packages=False,
                 update=False, stream=None, enabled=True, clock=time.monotonic):
        self.stream=stream if stream is not None else sys.stderr
        self.enabled=enabled and self.stream.isatty()
        self.clock=clock
        self.started=self.since=self.last_change=clock()
        self.label=("Full " if full else "")+("Deep" if deep else "Scan")
        self.label=self.label if live else "Image "+self.label
        self.budgets={}
        if update:
            self.budgets["Update"]=3.
        self.budgets["Files"]=None if full else 4.
        if live:
            self.budgets.update({"Processes":.8 if deep else .3})
            if deep:
                self.budgets.update({"PID views":.3,"TCP views":.2,"Tracing":.1,"eBPF":2.})
            if packages:
                self.budgets.update({"Package checks":45., "Package owners":5.})
        self.budgets["Report"]=.2
        self.phase=None
        self.units=0
        self.total=None
        self.rate=None
        self.counts=None
        self.stop=threading.Event()
        self.lock=threading.Lock()
        self.thread=None
        self.last_width=0
        self.last_sample=None
        self.last_units=None
        self.fraction=0.
        self.interval=(0.,1.)
        self.file_size=0
        self.file_read=0

    def __enter__(self):
        if self.enabled:
            self.thread=threading.Thread(target=self.pulse,daemon=True,name="terminal progress")
            try:
                self.thread.start()
            except RuntimeError:
                self.thread=None
                self.enabled=False
        return self

    def __exit__(self,*args):
        self.stop.set()
        if self.thread:
            self.thread.join()
            self.clear()

    def clear(self):
        if self.last_width:
            try:
                self.stream.write('\r'+' '*self.last_width+'\r')
                self.stream.flush()
            except OSError:
                self.enabled=False
            self.last_width=0

    def stage(self,phase,total=None,counts=None):
        if not self.enabled or phase not in self.budgets:
            return
        with self.lock:
            self.clear()
            self.phase=phase
            self.since=self.last_change=self.clock()
            self.units=0
            self.total=total
            self.counts=counts
            self.last_units=0
            self.last_sample=self.since
            self.rate=None
            self.render()

    def step(self,done,total=None):
        if self.enabled:
            self.units=done
            if total is not None:
                self.total=total

    def entries(self,iterator):
        # One walk. A bounded batch lets a nested directory refine its share of
        # the remaining work, even for small offline images on a much bigger disk.
        if not self.enabled:
            yield from iterator
            return
        base,span=self.interval
        batch=list(itertools.islice(iterator,513))
        if len(batch)>512:
            yield from itertools.chain(batch,iterator)
            return
        for position,entry in enumerate(batch):
            width=span/len(batch)
            self.interval=(base+width*position,width)
            self.fraction=self.interval[0]
            self.file_size=self.file_read=0
            yield entry
            self.file_size=self.file_read=0
            self.fraction=base+width*(position+1)
        self.interval=(base,span)

    def estimate(self,now):
        phase=self.phase
        elapsed=now-self.since
        amount=self.counts['bytes_read'] if self.counts is not None else self.units
        if amount!=self.last_units:
            delta=now-self.last_sample
            if delta>=.25:
                sample=(amount-self.last_units)/delta
                self.rate=sample if self.rate is None else .35*sample+.65*self.rate
                self.last_units,self.last_change,self.last_sample=amount,now,now
        if now-self.started < 1:
            return None
        phases=list(self.budgets)
        later=[self.budgets[s] for s in phases[phases.index(phase)+1:]]
        if None in later:
            return None
        cost=self.budgets[phase]
        if self.total and self.rate and self.rate>0 and amount<self.total:
            if now-self.last_change>5:
                return None
            left=(self.total-amount)/self.rate
        elif phase=="Files" and self.counts is not None and not self.total:
            fraction=self.fraction
            if self.file_size and self.file_read:
                fraction+=self.interval[1]*min(1,self.file_read/self.file_size)
            if now-self.last_change>5:
                return None
            if .01<=fraction<1:
                left=elapsed*(1-fraction)/fraction
                if cost and elapsed<cost:
                    left=.5*left+.5*(cost-elapsed)
            elif cost and elapsed<cost:
                left=cost-elapsed
            else:
                return None
        elif (cost is not None and elapsed<cost and phase!='Report'
              and (phase!='Files' or not self.total)):
            left=cost-elapsed
        else:
            return None
        remaining=left+sum(later)
        if remaining<.5:
            return None
        return min(99,round(100*(now-self.started)/(now-self.started+remaining))),remaining

    def line(self,now,width=100):
        elapsed=duration(now-self.started)
        eta=self.estimate(now)
        work=''
        if self.counts is not None:
            work=f" {self.counts['files']:,} files {self.counts['bytes_read']/1048576:.1f} MiB"
            if self.rate:
                work+=f' {self.rate/1048576:.1f} MiB/s'
        elif self.total:
            work=f' {self.units}/{self.total}'
        marker={'Files':'[1/3]','Report':'[3/3]','Update':'','Package checks':'[2/3]'}.get(self.phase,'[2/3]')
        tail='Estimating' if eta is None else f'~{eta[0]}% overall | ETA ~{duration(eta[1])}'
        label=f'{marker} {self.label} {self.phase}'.strip()
        for candidate in (f'{label}{work} | {elapsed} | {tail}',
                          f'{label} | {elapsed} | {tail}',
                          f'{self.phase} {elapsed} {tail.replace(" overall","")}',
                          f'{self.phase} {elapsed}'):
            if len(candidate)<=width:
                return candidate
        return candidate[:width]

    def render(self):
        if not self.enabled or not self.phase:
            return
        width=max(1,shutil.get_terminal_size((100,24)).columns-1)
        line=self.line(self.clock(),width)
        try:
            self.stream.write('\r'+line.ljust(min(width,self.last_width)))
            self.stream.flush()
            self.last_width=len(line)
        except (OSError,ValueError):
            self.enabled=False

    def pulse(self):
        while not self.stop.wait(1):
            with self.lock:
                self.render()

    def finish(self):
        self.stop.set()
        if self.thread:
            self.thread.join()
            self.clear()
            self.stream.write(f'{self.label} finished in {duration(self.clock()-self.started)}\n')
            self.stream.flush()
