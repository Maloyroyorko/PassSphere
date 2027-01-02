import {test} from 'node:test';
import assert from 'node:assert/strict';
import {attemptDelay,validAttemptLimit} from '../vault/attempts.mjs';
test('default and custom failed attempt thresholds are bounded',()=>{
  assert.deepEqual(Array.from({length:10},(_,i)=>attemptDelay(i+1)),[2000,2000,2000,2000,60000,120000,240000,480000,900000,900000]);
  assert.equal(attemptDelay(3,3),60000);assert.equal(attemptDelay(9,10),2000);assert.equal(attemptDelay(10,10),60000);
  for(const limit of [0,2,11,NaN,'5',3.5]){assert.equal(validAttemptLimit(limit),false);assert.equal(attemptDelay(5,limit),60000);}
});
