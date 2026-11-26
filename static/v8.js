
document.addEventListener("DOMContentLoaded",()=>{
  const body=document.body;
  const theme=localStorage.getItem("relay_theme");
  if(theme==="dark") body.classList.add("dark");

  document.getElementById("themeToggle")?.addEventListener("click",()=>{
    body.classList.toggle("dark");
    localStorage.setItem("relay_theme",body.classList.contains("dark")?"dark":"light");
  });

  document.getElementById("menuToggle")?.addEventListener("click",()=>{
    document.getElementById("sidebar")?.classList.toggle("open");
  });

  document.querySelectorAll(".host-copy").forEach(el=>{
    el.querySelector("button")?.addEventListener("click",async(e)=>{
      e.preventDefault();
      try{
        await navigator.clipboard.writeText(el.dataset.copy||"");
        const b=e.currentTarget, old=b.textContent;
        b.textContent="✓";
        setTimeout(()=>b.textContent=old,900);
      }catch(_){}
    });
  });

  if(window.RelayDashboard){
    const q=document.getElementById("searchBox");
    const st=document.getElementById("statusFilter");
    const gr=document.getElementById("groupFilter");
    const bl=document.getElementById("blockedFilter");
    const rows=[...document.querySelectorAll("#vpsTable tbody tr")];
    const counter=document.getElementById("visibleCount");
    function apply(){
      const term=(q?.value||"").toLowerCase();
      const status=st?.value||"";
      const group=gr?.value||"";
      const blocked=bl?.value||"";
      let shown=0;
      rows.forEach(r=>{
        const okQ=r.innerText.toLowerCase().includes(term);
        const okS=!status||r.dataset.status===status;
        const okG=!group||r.dataset.group===group;
        const okB=!blocked||r.dataset.blocked===blocked;
        const show=okQ&&okS&&okG&&okB;
        r.style.display=show?"":"none";
        if(show) shown++;
      });
      if(counter) counter.textContent=shown;
    }
    [q,st,gr,bl].forEach(el=>{el?.addEventListener("input",apply);el?.addEventListener("change",apply);});
  }
});
