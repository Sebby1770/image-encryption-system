// Dashboard behaviour. Loaded as a file so the page CSP can forbid inline script.
const select = document.querySelector("#algorithm-select");
const passphrase = document.querySelector("#passphrase-field input");
const note = document.querySelector("#algorithm-note");
const modal = document.querySelector("#share-modal");
const shareForm = document.querySelector("#share-form");
const sharePassField = document.querySelector("#share-passphrase-field");
const shareRsaField = document.querySelector("#share-rsa-field");
const shareFilename = document.querySelector("#share-filename");

function syncAlgorithmFields() {
  if (select.value === "RSA-HYBRID") {
    passphrase.required = false;
    passphrase.disabled = true;
    passphrase.value = "";
    note.textContent = "Locked to your account key. You open it with your account password, so there is no extra passphrase to remember.";
  } else {
    passphrase.required = true;
    passphrase.disabled = false;
    note.textContent = "Locked with a passphrase you choose. Anyone you give the passphrase to can open it.";
  }
}

function openShareModal(button) {
  const assetId = button.dataset.assetId;
  const algorithm = button.dataset.algorithm;
  shareForm.action = `/images/${assetId}/share`;
  shareFilename.textContent = button.dataset.filename;
  const useRsa = algorithm === "RSA-HYBRID";
  sharePassField.hidden = useRsa;
  shareRsaField.hidden = !useRsa;
  sharePassField.querySelector("input").required = !useRsa;
  shareRsaField.querySelector("input").required = useRsa;
  sharePassField.querySelector("input").value = "";
  shareRsaField.querySelector("input").value = "";
  modal.showModal();
}

select.addEventListener("change", syncAlgorithmFields);
syncAlgorithmFields();

document.querySelectorAll(".share-open").forEach((button) => {
  button.addEventListener("click", () => openShareModal(button));
});
document.querySelector("#share-cancel").addEventListener("click", () => modal.close());

const linkModal = document.querySelector("#link-modal");
const linkForm = document.querySelector("#link-form");
const linkPassField = document.querySelector("#link-passphrase-field");
const linkRsaField = document.querySelector("#link-rsa-field");
const linkFilename = document.querySelector("#link-filename");

function openLinkModal(button) {
  const assetId = button.dataset.assetId;
  const algorithm = button.dataset.algorithm;
  linkForm.action = `/images/${assetId}/link`;
  linkFilename.textContent = button.dataset.filename;
  const useRsa = algorithm === "RSA-HYBRID";
  linkPassField.hidden = useRsa;
  linkRsaField.hidden = !useRsa;
  linkPassField.querySelector("input").required = !useRsa;
  linkRsaField.querySelector("input").required = useRsa;
  linkPassField.querySelector("input").value = "";
  linkRsaField.querySelector("input").value = "";
  linkModal.showModal();
}

document.querySelectorAll(".link-open").forEach((button) => {
  button.addEventListener("click", () => openLinkModal(button));
});
document.querySelector("#link-cancel").addEventListener("click", () => linkModal.close());
