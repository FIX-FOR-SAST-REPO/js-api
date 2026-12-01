const fs = require("fs");
const { stdout, stderr } = require("process");
const { execFileSync } = require('child_process');

// Allowlist of permitted commands for CWE-78 remediation
const ALLOWED_COMMANDS = ['ls', 'pwd', 'date', 'whoami', 'echo'];

exports.runCommand = (data, callback) => {
  // Validate command against allowlist
  const cmdIndex = ALLOWED_COMMANDS.indexOf(data.command);
  if (cmdIndex === -1) {
    const err = new Error('Command not permitted');
    console.log('Error: ' + err);
    return callback(err);
  }

  // Retrieve safe command from allowlist
  const safeCommand = ALLOWED_COMMANDS.at(cmdIndex);

  try {
    // Use execFileSync with safe command (no shell invocation)
    const stdout = execFileSync(safeCommand, [], { encoding: 'utf8' });
    console.log('Stdout: ' + stdout);
    return callback(null, stdout);
  } catch (err) {
    console.log('Error: ' + err);
    return callback(err);
  }
};

// Allowlist of permitted files for CWE-73 remediation
const ALLOWED_FILES = ['config/settings.json', 'data/report.txt', 'logs/app.log'];

exports.getFile = (data, callback) => {
  // Validate filename against allowlist
  const fileIndex = ALLOWED_FILES.indexOf(data.fileName);
  if (fileIndex === -1) {
    const err = new Error('File access not permitted');
    console.log('Error true');
    return callback(err);
  }

  // Retrieve safe filename from allowlist
  const safeFileName = ALLOWED_FILES.at(fileIndex);

  fs.readFile(safeFileName, 'utf8', (err, filedata) => {
    if (err){
      console.log('Error true')
      return callback(err);
    }
    else {
      console.log('Error false')
      console.log('File Content: '+filedata)
      return callback(null,filedata)
    }
  })

};

