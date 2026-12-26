"""Chạy bằng python demo/run_demo.py --test trên máy có Tk và màn hình."""
import sys
import tkinter as tk
from pathlib import Path
if __name__ != '__main__':
    import unittest
    raise unittest.SkipTest('Dùng python demo/run_demo.py --test để kiểm tra giao diện')
sys.path.insert(0,str(Path.cwd()/'app'))
import demo_chuong4 as d
def fail(*a, **kw):
    raise RuntimeError(a)
d.messagebox.showerror = fail
d.messagebox.showwarning = fail
d.messagebox.askyesno = lambda *a,**kw:True
root=tk.Tk()
root.withdraw()
try:
    app=d.App(root)
    root.update_idletasks()
    def sync(label,fn,done,on_progress=None):
        def prog(msg=None,payload=None):
            if on_progress and payload:on_progress(payload)
        done(fn(prog))
        root.update_idletasks()
    app.run_bg=sync
    t=app.tab_step
    t.finish()
    assert (t.ac_reads,t.kmp_reads)==(6,24)
    assert sorted(t.ac_matches)==sorted(t.kmp_matches)==[(3,0),(3,1),(5,3)]
    t.e_pats.set("aab")
    t.e_text.set("aaaaa")
    t.reset()
    t.finish()
    assert t.kmp_comps==12,t.kmp_comps
    print("steps ok")
    t=app.tab_match
    t.nlines.set("500")
    t.load_source()
    t.use["Ngây thơ"].set(True)
    t.reps.set("1")
    t.run()
    print(t.verdict2.get())
    assert "43" in t.verdict2.get()
    t=app.tab_detect
    for csic in [False,True]:
        t.choose(csic)
        t.run()
        print(t.note.get())
        assert t.last_result["normalized"]["tp"]==(3006 if csic else 2495)
        assert len(t.wrong_rows.get_children())==(0 if csic else 43)
    t=app.tab_perf
    for desc,c in t.EXPS.items():
        t.exp.set(desc)
        t.preset(True)
        t.v_values.set({"E01":"0.001,0.002","E02":"1,3","E04":"0.05","E05":"105","E10":"1,2,3,5"}[c])
        if c in ("E02","E04","E10"):
            t.v_n.set("0.002")
        t.run()
        print(c,len(t.rows),t.verdict.get())
        assert len(t.rows)>1
    print("ALL TABS OK")
finally:
    root.destroy()
