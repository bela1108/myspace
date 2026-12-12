const current=document.getElementById('current');
const reports=[];
window.preferenceReports=reports;

async function render(action){
  const response=await fetch(action?'/prefs/'+action:'/prefs',{method:action?'POST':'GET'});
  if(!response.ok)throw new Error('Loading preview preferences failed');
  const json=await response.json();
  reports.push(json);
  current.textContent=JSON.stringify(json);
}
document.getElementById('apply').addEventListener('click',()=>render('screen'));
document.getElementById('remove').addEventListener('click',()=>render('units'));
document.getElementById('read').addEventListener('click',()=>render());
