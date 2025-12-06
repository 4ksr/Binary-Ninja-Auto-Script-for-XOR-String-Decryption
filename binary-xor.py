import struct, json, os, binaryninja

WANTED_REGS = {"rax"}    
MIN_ASSIGN = 4
USE_SSA = True       

def is_valid_string(dec_bytes: bytes) -> tuple[bool, str, float]:
    try:
        null_pos = dec_bytes.index(b'\x00')
        candidate = dec_bytes[:null_pos]
        if len(candidate) < 3: 
            return False, '', 0.0
        s = candidate.decode('ascii', errors='ignore')
        printable_count = sum(1 for c in s if 32 <= ord(c) <= 126)
        printable_ratio = printable_count / len(s) if len(s) > 0 else 0
        control_count = sum(1 for c in candidate if c < 32 and c != 0)
        symbol_count = sum(1 for c in s if not c.isalnum() and c != ' ')
        symbol_ratio = symbol_count / len(s) if len(s) > 0 else 0
        if control_count > len(s)*0.1 or printable_ratio < 0.7 or symbol_ratio > 0.5:
            return False, '', 0.0
        score = printable_ratio * len(s) 
        return True, s, score
    except ValueError:
        pass
    return False, '', 0.0

def match_assign(insn):
    ops = (binaryninja.LowLevelILOperation.LLIL_SET_REG,)
    if USE_SSA:
        ops = ops + (binaryninja.LowLevelILOperation.LLIL_SET_REG_SSA,)
    if insn.operation not in ops:
        return False
    try:
        if insn.dest.name not in WANTED_REGS:
            return False
    except Exception:
        return False
    if insn.src.operation != binaryninja.LowLevelILOperation.LLIL_CONST:
        return False
    return True

def run_on_bv(bv):
    bb_start = set()
    for func in bv.functions:
        for bb in func.llil:
            for instr in bb:
                if match_assign(instr):
                    try:
                        bb_start.add(instr.il_basic_block[0].address)
                    except Exception:
                        pass

    print(f"[+] Found {len(bb_start)} candidate basic block starts")
    
    key_stacks = []
    for start in sorted(bb_start):
        funcs = bv.get_functions_containing(start)
        if not funcs:
            continue
        func = funcs[0]
        stack = []
        for cbb in func.llil:
            if cbb[0].address == start:
                for instr in cbb:
                    if match_assign(instr):
                        try:
                            const_val = instr.src.constant & 0xFFFFFFFFFFFFFFFF
                            stack.append(const_val)
                        except Exception:
                            pass
        if len(stack) >= MIN_ASSIGN:
            key_stacks.append((start, stack))
            print(f"[+] BB {hex(start)}: {len(stack)} keys (first 3: {hex(stack[0]) if stack else 'N/A'}, {hex(stack[1]) if len(stack)>1 else 'N/A'}, {hex(stack[2]) if len(stack)>2 else 'N/A'})")

    if not key_stacks:
        print("[!] No high-assign BBs found.")
        return

    print(f"[+] Running pairwise XOR methods on {len(key_stacks)} stacks...")

    results = {}
    MASK = 0xFFFFFFFFFFFFFFFF

    for start, stack in key_stacks:
        slen = len(stack) // 2
        if slen >= 2:
            cts = stack[:slen]
            keys = stack[slen : slen + slen]
            if len(keys) >= slen:
                rqs = [(cts[i] & MASK) ^ (keys[i] & MASK) for i in range(slen)]
                try:
                    packed = struct.pack('<' + ('Q' * slen), *rqs)
                    valid, s, score = is_valid_string(packed)
                    if valid:
                        addr_hex = hex(start)
                        existing_score = results.get(addr_hex, ('', 0.0, ''))[1]
                        if score > existing_score:
                            results[addr_hex] = (s, score, 'half')
                            print(f"[+] Half/half at {addr_hex}: '{s}' (score: {score:.2f})")
                except Exception as e:
                    pass

        num_pairs = len(stack) // 2
        if num_pairs >= 2:
            rqs = [(stack[2*i] & MASK) ^ (stack[2*i+1] & MASK) for i in range(num_pairs)]
            try:
                packed = struct.pack('<' + ('Q' * num_pairs), *rqs)
                valid, s, score = is_valid_string(packed)
                if valid:
                    addr_hex = hex(start)
                    existing_score = results.get(addr_hex, ('', 0.0, ''))[1]
                    if score > existing_score:
                        results[addr_hex] = (s, score, 'interleaved')
                        print(f"[+] Interleaved at {addr_hex}: '{s}' (score: {score:.2f})")
            except Exception as e:
                pass

        if slen >= 2:
            keys_rev = stack[:slen]
            cts_rev = stack[slen : slen + slen]
            if len(cts_rev) >= slen:
                rqs = [(cts_rev[i] & MASK) ^ (keys_rev[i] & MASK) for i in range(slen)]
                try:
                    packed = struct.pack('<' + ('Q' * slen), *rqs)
                    valid, s, score = is_valid_string(packed)
                    if valid:
                        addr_hex = hex(start)
                        existing_score = results.get(addr_hex, ('', 0.0, ''))[1]
                        if score > existing_score:
                            results[addr_hex] = (s, score, 'reverse_half')
                            print(f"[+] Reverse half at {addr_hex}: '{s}' (score: {score:.2f})")
                except Exception as e:
                    pass

        if len(stack) >= 4:
            rqs = [(stack[i] & MASK) ^ (stack[i+1] & MASK) for i in range(0, len(stack)-1, 2)]
            try:
                packed = struct.pack('<' + ('Q' * len(rqs)), *rqs)
                valid, s, score = is_valid_string(packed)
                if valid:
                    addr_hex = hex(start)
                    existing_score = results.get(addr_hex, ('', 0.0, ''))[1]
                    if score > existing_score:
                        results[addr_hex] = (s, score, 'consecutive')
                        print(f"[+] Consecutive at {addr_hex}: '{s}' (score: {score:.2f})")
            except Exception as e:
                pass

    final_results = {addr: s for addr, (s, _, _) in results.items()}
    output_results(bv, final_results)

def output_results(bv, results):
    outpath = None
    try:
        filename = bv.file.filename if hasattr(bv.file, 'filename') else None
        if filename:
            outpath = os.path.abspath(filename) + ".extracted_strings.json"
            with open(outpath, "w", encoding="utf-8") as fh:
                json.dump(results, fh, indent=2, ensure_ascii=False)
            print(f"[+] Written JSON to: {outpath}")
    except Exception as e:
        print(f"[!] Could not write file: {e}")

    if not outpath:
        print("[+] Results (JSON):")
        print(json.dumps(results, indent=2, ensure_ascii=False))

    print(f"[+] Extracted {len(results)} unique strings.")

run_on_bv(bv)