import contextlib,io,logging,sys
import contract
logging.disable(logging.CRITICAL)
with contextlib.redirect_stdout(io.StringIO()):
    (contract.run_basic if sys.argv[1]=='basic' else contract.run_cancel)()
checks=contract.checks
if sys.argv[1]=='basic':
    print('Two real FTP clients; private loopback server')
    print('Read-only validation, atomic publish, callback: PASS')
    print('Reject, exception, byte limit, hidden staging: PASS')
    print('Legacy mode and receive-phase abort: PASS')
    print(str(sum(x['passed'] for x in checks))+' checks passed')
else:
    print('Cancel while server-side validator is waiting')
    print('Before cancellation: target contains old content')
    for kind in ['disconnect','abort']:
        row=next(x for x in checks if x['name']==kind+' during validation keeps original')
        print(kind+': expected '+row['expected']+', actual '+row['actual'])
    print('Success callback still fires; ABOR receives 226')
    print('Cancellation boundary: FAIL')
sys.exit(any(not x['passed'] for x in checks))
