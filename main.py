"""Northstar Group / QakBot-like *safe* five-minute forensic demonstration.
Usage: py main.py                 -> autonomous 300-second GUI simulation
       py main.py --demo --seed 2026 -> immediate five-minute virtual timeline
"""
from __future__ import annotations

import argparse
import json
import os
import time
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import ttk, messagebox

from engine import CASES_ROOT, DURATION, Simulator, USERS, money
from forensics import generate_report, load_case


class NorthstarUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("NORTHSTAR GROUP | QakBot Digital Forensics — Training")
        self.root.geometry("1420x870")
        self.root.minsize(1000, 670)
        self.root.configure(bg="#EFF3F8")
        self.sim = Simulator()
        self.is_running = False
        self.paused = False
        self.started_clock = 0.0
        self.paused_clock = 0.0
        self.paused_total = 0.0
        self.report_pdf: Path | None = None
        self.case_var = tk.StringVar(value="Няма стартирано дело")
        self.clock_var = tk.StringVar(value="05:00")
        self.phase_var = tk.StringVar(value="Нормална работа")
        self.balance_var = tk.StringVar(value=money(2_500_000_00))
        self.loss_var = tk.StringVar(value="0.00 EUR")
        self.accounts_var = tk.StringVar(value="0")
        self.status_var = tk.StringVar(value="Няма изпълнен malware. Всички записи са безопасна симулация.")
        self.seed_var = tk.StringVar(value="")
        self.last_event_count = -1
        self._style()
        self._layout()
        self._update_user_view()
        self.root.after(200, self._loop)

    def _style(self):
        sty = ttk.Style(self.root)
        if "clam" in sty.theme_names():
            sty.theme_use("clam")
        sty.configure("TFrame", background="#EFF3F8")
        sty.configure("TLabel", background="#EFF3F8", foreground="#19324C", font=("Segoe UI", 10))
        sty.configure("TNotebook", background="#EFF3F8", borderwidth=0)
        sty.configure("TNotebook.Tab", font=("Segoe UI", 10, "bold"), padding=(14, 11))
        sty.configure("Treeview", background="white", fieldbackground="white", rowheight=27, font=("Segoe UI", 9))
        sty.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))
        sty.configure("TButton", font=("Segoe UI", 10), padding=(12, 9))
        sty.configure("Horizontal.TProgressbar", background="#3F7CA8", troughcolor="#D9E5F0", thickness=14)

    def _layout(self):
        app = tk.Frame(self.root, bg="#EFF3F8")
        app.pack(fill="both", expand=True, padx=20, pady=17)
        header = tk.Frame(app, bg="#183652", padx=18, pady=14)
        header.pack(fill="x")
        tk.Label(header, text="NORTHSTAR / FINANCIAL OPERATIONS", fg="white", bg="#183652",
                 font=("Segoe UI", 18, "bold")).pack(anchor="w")
        tk.Label(header, text="Автоматична QakBot-подобна симулация · 5 минути · 100% фиктивни данни · Digital Forensics",
                 fg="#C9DAE9", bg="#183652", font=("Segoe UI", 10)).pack(anchor="w")
        control = tk.Frame(app, bg="#EFF3F8")
        control.pack(fill="x", pady=(13, 9))
        self.start_button = ttk.Button(control, text="Старт: 5-минутна симулация", command=self.start)
        self.start_button.pack(side="left", padx=(0, 9))
        self.pause_button = ttk.Button(control, text="Пауза", command=self.pause, state="disabled")
        self.pause_button.pack(side="left", padx=(0, 9))
        ttk.Button(control, text="Отвори PDF доклада", command=self.open_pdf).pack(side="left", padx=(0, 9))
        ttk.Button(control, text="Папка на разследването", command=self.open_case).pack(side="left", padx=(0, 13))
        ttk.Label(control,text="Seed (по избор):").pack(side="left")
        ttk.Entry(control, textvariable=self.seed_var, width=12).pack(side="left", padx=5)

        metrics = tk.Frame(app, bg="#EFF3F8")
        metrics.pack(fill="x", pady=(0, 10))
        for label, variable in [
            ("ОСТАВАЩО ВРЕМЕ",self.clock_var), ("СЧЕТОВОДНА НАЛИЧНОСТ",self.balance_var),
            ("СЦЕНАРНА ЗАГУБА",self.loss_var), ("ПРОЧЕТЕНИ СМЕТКИ",self.accounts_var),
        ]:
            frame = tk.Frame(metrics, bg="white", highlightbackground="#D8E3EE", highlightthickness=1)
            frame.pack(side="left", fill="x", expand=True, padx=(0, 8))
            tk.Label(frame,text=label,font=("Segoe UI",9),fg="#657B91",bg="white").pack(anchor="w",padx=14,pady=(11,1))
            tk.Label(frame,textvariable=variable,font=("Segoe UI",17,"bold"),fg="#183652",bg="white").pack(anchor="w",padx=14,pady=(0,11))

        self.progress = ttk.Progressbar(app, maximum=300, value=0, style="Horizontal.TProgressbar")
        self.progress.pack(fill="x", pady=(0,8))
        info = tk.Frame(app,bg="#EFF3F8")
        info.pack(fill="x", pady=(0,9))
        ttk.Label(info, textvariable=self.case_var).pack(anchor="w")
        ttk.Label(info,textvariable=self.phase_var,foreground="#9A3D38",font=("Segoe UI",10,"bold")).pack(anchor="w",pady=(3,0))
        ttk.Label(info,textvariable=self.status_var,wraplength=1250).pack(anchor="w",pady=(3,0))

        tabs = ttk.Notebook(app)
        tabs.pack(fill="both",expand=True)
        event_tab = ttk.Frame(tabs,padding=7)
        tx_tab = ttk.Frame(tabs,padding=7)
        account_tab = ttk.Frame(tabs,padding=7)
        user_tab = ttk.Frame(tabs,padding=7)
        evidence_tab = ttk.Frame(tabs,padding=7)
        tabs.add(event_tab,text="Forensic Timeline")
        tabs.add(tx_tab,text="Транзакции")
        tabs.add(account_tab,text="Банкови сметки")
        tabs.add(user_tab,text="Служители и IP адреси")
        tabs.add(evidence_tab,text="Доказателства")

        self.event_tree = self._tree(event_tab,
            [("utc","UTC",170),("id","Event ID",80),("severity","Риск",85),
             ("uid","User ID",95),("src","Source IP",123),("target","Target",170),
             ("description","Действие",590)])
        self.event_tree.tag_configure("HIGH",background="#FDE8E7",foreground="#972B35")
        self.event_tree.tag_configure("MEDIUM",background="#FFF2D6",foreground="#7B551C")
        self.event_tree.tag_configure("INFO",foreground="#246845")
        self.event_tree.bind("<<TreeviewSelect>>",self._event_details)
        ttk.Label(event_tab,text="Подробни полета на избраното събитие (синтетичен JSON)").pack(anchor="w",pady=(7,3))
        self.detail_text = tk.Text(event_tab,height=9,wrap="word",font=("Consolas",9),
                                   bg="#172B43",fg="#F1F4F7",relief="flat")
        self.detail_text.pack(fill="x")
        self.detail_text.configure(state="disabled")

        self.tx_tree = self._tree(tx_tab,[("time","UTC",170),("txid","Transaction ID",120),
            ("user","User ID",100),("direction","Посока",90),("status","Статус",100),
            ("sum","Сума",120),("payee","Контрагент",260),("origin","Тип",190)])
        self.tx_tree.tag_configure("suspect",background="#FDE8E7")
        self.acc_tree = self._tree(account_tab,[("aid","Учебна сметка",155),("owner","Титуляр",270),
            ("balance","Баланс",145),("status","Статус",120),("readtime","Прочетена (UTC)",190),
            ("event","Доказателство",110)])
        self.acc_tree.tag_configure("affected",background="#FDE8E7",foreground="#9A3038")
        self.user_tree = self._tree(user_tab,[("uid","User ID",130),("name","Потребител",260),
            ("role","Роля",190),("host","Работна станция",165),("ip","IP адрес",150)])
        self.evidence_text = tk.Text(evidence_tab,font=("Consolas",10),wrap="word",bg="white",fg="#183652",padx=12,pady=12)
        self.evidence_text.pack(fill="both",expand=True)
        self._set_evidence("Всеки нов случай генерира собствена папка cases/<CASE_ID>/evidence.\n\n"
             "В нея се съхраняват audit_events.jsonl, users_demo.json, accounts_demo.csv,\n"
             "email_headers.json, process_events.json, registry_events.json, network_events.csv,\n"
             "timeline.csv, exposed_data_manifest.json и SHA-256 manifest.\n\n"
             "Файловете съдържат само тестови данни. Няма реална мрежова връзка.")

    def _tree(self,parent,spec):
        holder=ttk.Frame(parent)
        holder.pack(fill="both",expand=True)
        columns=[v[0] for v in spec]
        tree=ttk.Treeview(holder,columns=columns,show="headings",selectmode="browse")
        for key,label,width in spec:
            tree.heading(key,text=label)
            tree.column(key,width=width,minwidth=60,stretch=(key in ("description","payee","owner","name")))
        scroll=ttk.Scrollbar(holder,orient="vertical",command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        tree.pack(side="left",fill="both",expand=True)
        scroll.pack(side="right",fill="y")
        return tree

    def _update_user_view(self):
        self.user_tree.delete(*self.user_tree.get_children())
        for u in USERS:
            self.user_tree.insert("","end",iid=u["user_id"],values=(u["user_id"],u["name"],u["role"],u["host"],u["ip"]))

    def _set_evidence(self,txt):
        self.evidence_text.configure(state="normal")
        self.evidence_text.delete("1.0","end")
        self.evidence_text.insert("1.0",txt)
        self.evidence_text.configure(state="disabled")

    def start(self):
        if self.is_running:
            return
        raw = self.seed_var.get().strip()
        try:
            seed = int(raw) if raw else None
        except ValueError:
            messagebox.showerror("Невалиден seed", "Използвай цяло число или празно поле.")
            return
        try:
            folder = self.sim.start(seed=seed)
        except Exception as exc:
            messagebox.showerror("Грешка при стартиране",str(exc))
            return
        self.report_pdf=None
        self.started_clock=time.monotonic()
        self.paused_total=0.0
        self.paused=False
        self.is_running=True
        self.last_event_count=-1
        self.start_button.configure(state="disabled")
        self.pause_button.configure(state="normal",text="Пауза")
        self.case_var.set(f"Дело: {self.sim.case_id} · seed: {self.sim.seed} · директорий: {folder}")
        self.status_var.set(f"Симулацията стартира. Учебен потребител: {self.sim.victim['user_id']} / "
                            f"{self.sim.victim['host']} / {self.sim.victim['ip']}; фиктивен външен IP: {self.sim.source_ip}")
        self._update_tables()

    def pause(self):
        if not self.is_running:
            return
        if self.paused:
            self.paused_total+=time.monotonic()-self.paused_clock
            self.paused=False
            self.pause_button.configure(text="Пауза")
        else:
            self.paused_clock=time.monotonic()
            self.paused=True
            self.pause_button.configure(text="Продължи")

    def _loop(self):
        if self.is_running and not self.paused:
            elapsed = min(DURATION,int(time.monotonic()-self.started_clock-self.paused_total))
            if elapsed >= self.sim.elapsed:
                try:
                    self.sim.advance(elapsed)
                except Exception as exc:
                    self.is_running=False
                    self.start_button.configure(state="normal")
                    messagebox.showerror("Грешка в симулацията",str(exc))
                else:
                    if len(self.sim.events)!=self.last_event_count:
                        self._update_tables()
                    self.progress["value"]=elapsed
                    self.clock_var.set(f"{(DURATION-elapsed)//60:02d}:{(DURATION-elapsed)%60:02d}")
                    if self.sim.finished:
                        self._complete()
        self.root.after(250,self._loop)

    def _update_tables(self):
        self.last_event_count=len(self.sim.events)
        self.phase_var.set("Текущ етап: " + self.sim.current_phase)
        self.balance_var.set(money(self.sim.balance))
        self.loss_var.set(money(self.sim.fraud_total))
        reads={ev["details"]["account_id"]:ev for ev in self.sim.events if ev["type"]=="ACCOUNT_READ"}
        self.accounts_var.set(str(len(reads)))
        self.event_tree.delete(*self.event_tree.get_children())
        for ev in reversed(self.sim.events):
            self.event_tree.insert("","end",iid=ev["event_id"],values=(
                ev["timestamp_utc"],ev["event_id"],ev["severity"],ev["user_id"],
                ev["source_ip"],ev["target"],ev["description"]),tags=(ev["severity"],))
        self.tx_tree.delete(*self.tx_tree.get_children())
        for t in reversed(self.sim.transactions):
            self.tx_tree.insert("","end",iid=t["tx_id"],values=(
                t["utc_time"],t["tx_id"],t["user_id"],t["direction"],t["status"],
                money(t["amount_cents"]),t["payee"],t["origin"]),
                tags=("suspect",) if t["origin"]!="LEGITIMATE" else ())
        self.acc_tree.delete(*self.acc_tree.get_children())
        for a in self.sim.accounts:
            ev=reads.get(a["account_id"])
            self.acc_tree.insert("","end",iid=a["account_id"],values=(
                a["account_id"],a["owner"],money(a["balance_cents"]),
                "ПРОЧЕТЕНА" if ev else "Незасегната",ev["timestamp_utc"] if ev else "—",
                ev["event_id"] if ev else "—"),tags=("affected",) if ev else ())
        if self.sim.events:
            last=self.sim.events[-1]
            self.status_var.set(f"{last['timestamp_utc']} · {last['event_id']} · " + last["description"])
        self._set_evidence(f"Дело: {self.sim.case_id}\n"
             f"Изминало време: {self.sim.elapsed} / 300 секунди\n"
             f"Служител: {self.sim.victim['user_id']} · {self.sim.victim['name']}\n"
             f"IP на служител: {self.sim.victim['ip']}\n"
             f"Учебен IP на предполагаем подател: {self.sim.source_ip}\n"
             f"Прочетени сметки: {len(reads)}\n"
             f"Действия в журнала: {len(self.sim.events)}\n\n"
             f"Папка с доказателства: {self.sim.case_dir / 'evidence'}\n\n"
             "Действителни: само локални JSON, CSV и текстови файлове.\n"
             "Синтетични: имейл, процеси, Registry, C2, достъп до сметки и мрежов път.\n"
             "Доставката към mock_external_sink е локално учебно копиране, не пренос по интернет.")

    def _event_details(self,_event=None):
        selection=self.event_tree.selection()
        if not selection:
            return
        ev=next((x for x in self.sim.events if x["event_id"]==selection[0]),None)
        if ev:
            self.detail_text.configure(state="normal")
            self.detail_text.delete("1.0","end")
            self.detail_text.insert("1.0",json.dumps(ev,ensure_ascii=False,indent=2))
            self.detail_text.configure(state="disabled")

    def _complete(self):
        self.is_running=False
        self.start_button.configure(state="normal")
        self.pause_button.configure(state="disabled")
        try:
            self.report_pdf,_,_=generate_report(self.sim.case_dir)
        except Exception as exc:
            messagebox.showerror("Грешка при PDF генериране",str(exc))
            return
        self.status_var.set(f"Разследването завърши автоматично. PDF: {self.report_pdf}")
        self.open_pdf()
        messagebox.showinfo("Готов forensic доклад",f"Докладът е създаден автоматично:\n{self.report_pdf}")

    @staticmethod
    def _open_path(path: Path):
        if os.name=="nt":
            os.startfile(str(path))
        else:
            webbrowser.open(path.resolve().as_uri())

    def open_pdf(self):
        if self.report_pdf and self.report_pdf.exists():
            try:
                self._open_path(self.report_pdf)
            except OSError as exc:
                messagebox.showerror("Отваряне",str(exc))
        else:
            messagebox.showinfo("Доклад", "PDF се създава автоматично след края на петминутната симулация.")

    def open_case(self):
        if self.sim.case_dir:
            try:
                self._open_path(self.sim.case_dir)
            except OSError as exc:
                messagebox.showerror("Папка",str(exc))
        else:
            messagebox.showinfo("Дело", "Първо стартирай симулацията.")


def main():
    parser=argparse.ArgumentParser(description="Northstar QakBot-like DFIR training lab")
    parser.add_argument("--demo",action="store_true",help="Instantly generate simulated 5-minute case and PDF")
    parser.add_argument("--seed",type=int,default=2026,help="Reproducible scenario seed for --demo")
    args=parser.parse_args()
    if args.demo:
        sim=Simulator()
        case=sim.run_demo(seed=args.seed)
        pdf,md,htm=generate_report(case)
        print(f"Дело: {sim.case_id}")
        print(f"Първоначален потребител: {sim.victim['user_id']} ({sim.victim['ip']})")
        print(f"Прочетени учебни сметки: {len([e for e in sim.events if e['type']=='ACCOUNT_READ'])}")
        print(f"Извеждане: {sim.exfil_status} (без мрежов трансфер)")
        print(f"Събития: {len(sim.events)}; транзакции: {len(sim.transactions)}")
        print(f"PDF: {pdf}\nMarkdown: {md}\nHTML: {htm}")
        return
    root=tk.Tk()
    NorthstarUI(root)
    root.mainloop()


if __name__=="__main__":
    main()
