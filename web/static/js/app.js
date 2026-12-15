document.querySelector('.menu')?.addEventListener('click',()=>document.querySelector('.sidebar').classList.toggle('open'));
async function mutate(url,method='POST',body){return fetch(url,{method,headers:{'Content-Type':'application/json','X-Requested-With':'LogSentinel'},body:body?JSON.stringify(body):undefined})}
