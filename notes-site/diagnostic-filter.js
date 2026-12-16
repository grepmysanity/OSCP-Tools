(() => { 'use strict';
  const q=document.getElementById('diagQuery'),cat=document.getElementById('diagCategory'),tbody=document.querySelector('#diagnosticTable tbody'),count=document.getElementById('diagCount');
  if(!q||!cat||!tbody||!count)return;
  const rows=[...tbody.rows].map(row=>({row,text:row.textContent.toLowerCase().normalize('NFKD'),category:row.dataset.category}));
  function update(){const text=q.value.trim().toLowerCase().normalize('NFKD'),words=text.split(/\s+/).filter(Boolean);let shown=0;
    for(const item of rows){const visible=(!cat.value||item.category===cat.value)&&words.every(w=>item.text.includes(w));item.row.hidden=!visible;if(visible)shown++;}
    count.textContent=shown+' of '+rows.length+' routes match. Errors are clues; confirm prerequisites and effective permissions.';
  }
  q.addEventListener('input',update);cat.addEventListener('change',update);
  const param=new URLSearchParams(location.search).get('error');if(param){q.value=param.slice(0,160);update();}
})();
