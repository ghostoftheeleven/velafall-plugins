// Production uses one short-lived reader. Only verified function sources
// enter the worker module. Parameters travel separately by structured clone.
export function createSirenaReader(db) {
  const codec=createSirenaEvents({isIP});
  const hunt=createSirenaHunt({codec,detection:createSirenaDetection({db})});
  const packages=createSirenaPackage({createHash,gzipSync,gunzipSync});
  return createSirenaQueries({db,codec,hunt,packages,DatabaseSync,gunzipSync,createDetection:createSirenaDetection});
}

export function startSirenaReader() {
  const db=new DatabaseSync(workerData.file,{readOnly:true});
  db.exec('PRAGMA query_only=ON;PRAGMA trusted_schema=OFF;PRAGMA temp_store=FILE;PRAGMA cache_size=-4096;PRAGMA busy_timeout=1000');
  const read=createSirenaReader(db);
  parentPort.on('message',({name,args})=>{
    try {
      db.exec('BEGIN');
      const value=read(name,args);
      db.exec('COMMIT');
      parentPort.postMessage({value});
    } catch (error) {
      if(db.isTransaction) db.exec('ROLLBACK');
      parentPort.postMessage({error:error.code==='ERR_SQLITE_ERROR'?'Не удалось прочитать журнал Сирены':String(error.message||error).slice(0,400)});
    }
  });
}
