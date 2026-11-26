import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from app import main as m

POLL_SECONDS=2

def claim_next_job():
    conn=m.db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        row=conn.execute("""
            SELECT * FROM remote_jobs
            WHERE status='PENDING'
            ORDER BY id ASC
            LIMIT 1
        """).fetchone()
        if not row:
            conn.rollback()
            return None
        now=m.utcnow()
        cur=conn.execute("""
            UPDATE remote_jobs
            SET status='RUNNING', started_at=?, message=NULL
            WHERE id=? AND status='PENDING'
        """,(now,row["id"]))
        if cur.rowcount != 1:
            conn.rollback()
            return None
        conn.commit()
        return dict(row)
    finally:
        conn.close()


def claim_monthly_reboot_batch(first_job):
    """Claim up to 5 jobs from exactly the same monthly reboot batch."""
    jobs=[dict(first_job)]
    batch_id=str(first_job.get("batch_id") or "")
    if not batch_id.startswith("MONTHLY_REBOOT:"):
        return jobs

    conn=m.db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        rows=conn.execute("""
            SELECT *
            FROM remote_jobs
            WHERE action='REBOOT'
              AND status='PENDING'
              AND batch_id=?
            ORDER BY id ASC
            LIMIT 4
        """,(batch_id,)).fetchall()

        now=m.utcnow()
        for row in rows:
            cur=conn.execute("""
                UPDATE remote_jobs
                SET status='RUNNING', started_at=?, message=NULL
                WHERE id=? AND status='PENDING'
            """,(now,row["id"]))
            if cur.rowcount==1:
                jobs.append(dict(row))

        conn.commit()
        return jobs
    finally:
        conn.close()

def finish(job_id,status,message="",log_id=None):
    conn=m.db()
    try:
        conn.execute("""
            UPDATE remote_jobs
            SET status=?, message=?, log_id=?, finished_at=?
            WHERE id=?
        """,(status,(message or "")[:1000],log_id,m.utcnow(),job_id))
        conn.commit()
    finally:
        conn.close()

def set_monthly_reboot_protection(server_id, enabled):
    conn=m.db()
    try:
        conn.execute(
            "UPDATE servers SET monthly_reboot_protected=?, updated_at=? WHERE id=?",
            (1 if enabled else 0, m.utcnow(), server_id)
        )
        conn.commit()
    finally:
        conn.close()


def load_server(server_id):
    conn=m.db()
    try:
        return conn.execute("SELECT * FROM servers WHERE id=?",(server_id,)).fetchone()
    finally:
        conn.close()

def run_job(job):
    server=load_server(job["server_id"])
    if not server:
        finish(job["id"],"ERROR","VPS không còn tồn tại.")
        return

    try:
        if job["action"]=="TEST_SSH":
            code,out,err=m.ssh_exec_server(
                server,
                'printf "RELAY_SSH_OK\\n"; whoami; id -u',
                timeout=30,
                require_root=True
            )
            detail=((out or "")+"\n"+(err or "")).strip()
            ok=(code==0 and "RELAY_SSH_OK" in (out or "") and "root" in (out or "").splitlines() and "0" in (out or "").splitlines())
            if ok:
                m.log_activity("SSH_TEST",f"SSH + quyền root OK trên {server['name']}","INFO",server["id"])
                finish(job["id"],"SUCCESS","SSH + quyền root OK.")
            else:
                m.log_activity("SSH_TEST",f"SSH/root lỗi trên {server['name']}: {detail[:220]}","ERROR",server["id"])
                finish(job["id"],"ERROR",detail or f"exit code {code}")
            return

        if job["action"]=="REBOOT":
            before=str(server["last_seen"] or "")
            batch_id=str(job.get("batch_id") or "")
            is_monthly=batch_id.startswith("MONTHLY_REBOOT:")

            # Protection MUST exist before the reboot command is sent.
            if is_monthly:
                set_monthly_reboot_protection(server["id"], True)

            code,out,err=m.ssh_exec_server(
                server,
                "nohup sh -c 'sleep 2; systemctl reboot' >/dev/null 2>&1 &",
                timeout=20,
                require_root=True
            )

            if code!=0:
                # Reboot command was not accepted, so this VPS never entered the
                # intentional reboot window. Release protection immediately.
                if is_monthly:
                    set_monthly_reboot_protection(server["id"], False)
                finish(job["id"],"ERROR",((out or "")+"\n"+(err or "")).strip() or f"exit code {code}")
                return

            started=time.time()
            deadline=started+240

            while time.time()<deadline:
                time.sleep(10)
                cur=load_server(server["id"])

                if cur and cur["status"]=="ONLINE" and str(cur["last_seen"] or "")>before and time.time()-started<60:
                    # A heartbeat can arrive before reboot has actually started.
                    continue

                if cur and cur["status"]=="ONLINE" and str(cur["last_seen"] or "")>before:
                    if is_monthly:
                        set_monthly_reboot_protection(server["id"], False)

                    m.log_activity(
                        "MONTHLY_REBOOT_OK",
                        f"{server['name']} đã online lại sau reboot",
                        "INFO",
                        server["id"]
                    )
                    finish(job["id"],"SUCCESS","VPS đã reboot và heartbeat trở lại.")
                    return

            # Reboot was sent but recovery is not proven. Keep protection ON.
            # This is deliberate: DNS must not replace this VPS automatically.
            finish(
                job["id"],
                "ERROR",
                "Đã gửi reboot nhưng chưa thấy VPS online lại trong 240 giây; DNS protection vẫn được giữ."
            )
            return

        if job["action"]=="INSTALL":
            command=m.make_install_command(server)
            if not command:
                finish(job["id"],"ERROR","Không có lệnh cài Agent/Nyanpass.")
                return
            code,out,err=m.ssh_exec_server(server,command,timeout=900,require_root=True)
            detail=((out or "")+"\n"+(err or "")).strip()
            if code==0:
                log_id=m.log_remote_install(server,"SUCCESS",code,out,err)
                m.log_activity("REMOTE_INSTALL",f"Cài Agent/Nyanpass thành công trên {server['name']}","INFO",server["id"])
                finish(job["id"],"SUCCESS","Cài đặt thành công.",log_id)
            else:
                log_id=m.log_remote_install(server,"ERROR",code,out,err)
                m.log_activity("REMOTE_INSTALL",f"Cài Agent/Nyanpass lỗi trên {server['name']}: {detail[:220]}","ERROR",server["id"])
                finish(job["id"],"ERROR",detail or f"exit code {code}",log_id)
            return

        if job["action"]=="UPDATE_AGENT":
            command=m.make_agent_update_command(server)
            if not command:
                finish(job["id"],"ERROR","Không tạo được lệnh cập nhật Agent.")
                return
            code,out,err=m.ssh_exec_server(server,command,timeout=300,require_root=True)
            detail=((out or "")+"\n"+(err or "")).strip()
            if code==0:
                log_id=m.log_remote_install(server,"SUCCESS",code,out,err)
                m.log_activity("AGENT_UPDATE",f"Cập nhật Relay Agent thành công trên {server['name']}","INFO",server["id"])
                finish(job["id"],"SUCCESS","Cập nhật Agent thành công.",log_id)
            else:
                log_id=m.log_remote_install(server,"ERROR",code,out,err)
                m.log_activity("AGENT_UPDATE",f"Cập nhật Relay Agent lỗi trên {server['name']}: {detail[:220]}","ERROR",server["id"])
                finish(job["id"],"ERROR",detail or f"exit code {code}",log_id)
            return

        finish(job["id"],"ERROR","Loại job không hỗ trợ.")
    except Exception as e:
        msg=f"{type(e).__name__}: {e}"
        try:
            if job["action"] in ("INSTALL","UPDATE_AGENT"):
                log_id=m.log_remote_install(server,"ERROR",None,"",msg+"\n"+traceback.format_exc())
            else:
                log_id=None
        except Exception:
            log_id=None
        finish(job["id"],"ERROR",msg,log_id)

def recover_stale_jobs():
    conn=m.db()
    try:
        conn.execute("""
            UPDATE remote_jobs
            SET status='ERROR',
                message='INTERRUPTED: background worker restarted while this job was running.',
                finished_at=?
            WHERE status='RUNNING'
        """,(m.utcnow(),))
        conn.commit()
    finally:
        conn.close()

def main():
    m.ensure_schema()
    recover_stale_jobs()
    while True:
        job=claim_next_job()
        if job:
            batch_id=str(job.get("batch_id") or "")
            if job.get("action")=="REBOOT" and batch_id.startswith("MONTHLY_REBOOT:"):
                jobs=claim_monthly_reboot_batch(job)
                with ThreadPoolExecutor(max_workers=5) as pool:
                    futures=[pool.submit(run_job,j) for j in jobs]
                    for future in futures:
                        try:
                            future.result()
                        except Exception:
                            traceback.print_exc()
            else:
                run_job(job)
        else:
            time.sleep(POLL_SECONDS)

if __name__=="__main__":
    main()
