import "./integration-env";

if (!process.env.APP_URL) throw new Error("security tests need APP_URL, the running app (run them in the compose toolbox)");
