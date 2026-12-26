import { analyze, type Job } from './pipeline'

// Runs in a disposable utility process. It has no network code and never starts another program.
const port = process.parentPort
port.on('message', async ({ data }: { data: Job }) => {
  try { const report = await analyze(data, (e) => port.postMessage(e)); port.postMessage({ type: 'done', id: data.id, report }) } catch (e) {
    const err = e as NodeJS.ErrnoException
    const blocked = err.errno === -4094 || /UNKNOWN|virus/i.test(err.message)
    const message = err.code === 'ENOENT' ? 'File not found' : blocked ? 'Windows blocked access. Antivirus may have quarantined the file' : err.code === 'EPERM' || err.code === 'EACCES' || err.code === 'EBUSY' ? 'Access to the file was denied' : err.message
    port.postMessage({ type: 'failed', id: data.id, message })
  }
})
