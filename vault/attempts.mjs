export const DEFAULT_ATTEMPT_LIMIT=5;
export const validAttemptLimit=n=>Number.isSafeInteger(n)&&n>=3&&n<=10;
export function attemptDelay(failures,limit=DEFAULT_ATTEMPT_LIMIT){
  if(!validAttemptLimit(limit))limit=DEFAULT_ATTEMPT_LIMIT;
  if(!Number.isSafeInteger(failures)||failures<1)return 0;
  return failures<limit?2000:Math.min(900000,60000*2**Math.min(4,failures-limit));
}
