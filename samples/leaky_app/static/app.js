// Leaky Shop client script (deliberately leaky demo).

function rememberUser(user) {
  // planted: user email kept in localStorage
  localStorage.setItem("user_email", user.email);
}

function locate() {
  // planted: location requested
  navigator.geolocation.getCurrentPosition(function (pos) { sendToServer(pos); });
}

function onLogin(user) {
  // planted: whole user object written to the console
  console.log(user);
}

function sendToServer(data) {
  return fetch("/api/events", { method: "POST", body: JSON.stringify(data) });
}
