'use strict';
const x = document.getElementById('x');
x.onclick = () => window.fsx.exit();
/* shows while the mouse is moving (and for a few seconds after), and whenever the pointer is over it */
let hide = null;
window.peek = () => { x.classList.add('peek'); clearTimeout(hide); hide = setTimeout(() => x.classList.remove('peek'), 3000); };
window.peek();
