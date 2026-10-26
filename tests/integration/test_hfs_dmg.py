"""HFS+ catalogs / overflow forks and UDIF chunk metadata / contents / CRC."""
import hashlib
import json
from pathlib import Path
import plistlib
import struct
import unittest
import zlib
from _paths import SOURCE_DIR
from _functional import diagnostics,run,tree
import test_comprehensive as base

NEW,REF=base.NEW,base.REF
ROOT=SOURCE_DIR/"tests/fixtures/hfs-dmg"
CASES=json.loads((ROOT/"manifest.json").read_text())["cases"]


def catalog(data):
    block=int.from_bytes(data[1064:1068],"big");start=int.from_bytes(data[1312:1316],"big")*block
    node=int.from_bytes(data[start+32:start+34],"big");leaf=int.from_bytes(data[start+24:start+28],"big")
    return start,node,leaf


def edit_dmg(source,edit):
    trailer=bytearray(source[-512:]);offset,length=struct.unpack_from(">QQ",trailer,216)
    plist=plistlib.loads(source[offset:offset+length]);table=bytearray(plist["resource-fork"]["blkx"][0]["Data"])
    edit(table);plist["resource-fork"]["blkx"][0]["Data"]=bytes(table)
    xml=plistlib.dumps(plist);struct.pack_into(">QQ",trailer,216,offset,len(xml))
    if int.from_bytes(trailer[352:356],"big")==2:struct.pack_into(">I",trailer,360,zlib.crc32(table[72:76]))
    return source[:offset]+xml+trailer


class HfsDmg(unittest.TestCase):
    setUp=base.FunctionalTests.setUp
    successful=base.FunctionalTests.successful

    def unpack(self,binary,path,fmt,out,*options):
        self.successful(binary,"x","-y",f"-t{fmt}",*options,f"-o{out}",path)
        return tree(out)

    def test_hfs_catalog_contents(self):
        for name,case in CASES.items():
            if case["format"]!="HFS":continue
            with self.subTest(name=name):
                expected={k:(v["size"],v["sha256"]) for k,v in case["files"].items() if ":" not in k}
                for index,binary in enumerate((REF,NEW)):
                    out=self.root/f"{index}-{name}"
                    self.assertEqual(self.unpack(binary,ROOT/name,"HFS",out),expected)
                    self.successful(binary,"t","-tHFS",ROOT/name)

    def test_dmg_full_blkx_images(self):
        for name,case in CASES.items():
            if case["format"]!="Dmg":continue
            with self.subTest(name=name):
                expected={k:(v["size"],v["sha256"]) for k,v in case["files"].items()}
                for index,binary in enumerate((REF,NEW)):
                    self.assertEqual(self.unpack(binary,ROOT/name,"Dmg",self.root/f"{index}-{name}"),expected)
                    self.successful(binary,"t","-tDmg",ROOT/name)
        data=bytearray((ROOT/"copy.dmg").read_bytes())
        data[-512+80:-512+88]=b"\0"*8;data[-512+352:-512+360]=b"\0"*8
        path=self.root/"file-crc-only.dmg";path.write_bytes(data)
        self.successful(NEW,"t","-tDmg",path)

    def test_resource_forks_and_overflow(self):
        for index,binary in enumerate((REF,NEW)):
            out=self.root/f"forks-{index}";self.unpack(binary,ROOT/"plus.hfs","HFS",out,"-sns")
            resource=out/"MlibPlus/forked.bin:rsrc"
            self.assertEqual(resource.read_bytes(),b"resource fork bytes"*31)
            self.assertEqual((out/"MlibPlus/overflow.bin").read_bytes(),(out/"MlibPlus/large.bin").read_bytes())
            self.assertTrue((out/"MlibPlus/nested/unicode-测试🚀.txt").is_file())
            self.successful(binary,"t","-tHFS","-sns",ROOT/"plus.hfs")

    def test_hfs_header_tree_and_fork_errors(self):
        original=(ROOT/"plus.hfs").read_bytes();start,node,leaf=catalog(original)
        mutations=[original[:1500],original[:-8192]]
        for at,value in ((1064,513),(1024+272+12,0xffffffff),(start+16,0xffffffff),(start+leaf*node,leaf)):
            data=bytearray(original);struct.pack_into(">I",data,at,value);mutations.append(data)
        data=bytearray(original);data[start+leaf*node+8]=0;mutations.append(data)
        data=bytearray(original);struct.pack_into(">H",data,start+(leaf+1)*node-2,1);mutations.append(data)
        data=bytearray(original);struct.pack_into(">H",data,start+leaf*node+14,3);mutations.append(data)
        for index,data in enumerate(mutations):
            path=self.root/f"bad-hfs-{index}.hfs";path.write_bytes(data)
            result=run(NEW,"t","-tHFS",path,timeout=15);self.assertIn(result.returncode,(1,2),diagnostics(result))

    def test_dmg_ranges_gaps_and_checksums(self):
        original=(ROOT/"zlib.dmg").read_bytes();mutations=[original[:-1]]
        for at,value in ((24,len(original)+1),(216,len(original)+1),(224,0xffffffffffffffff)):
            data=bytearray(original);struct.pack_into(">Q",data,len(data)-512+at,value);mutations.append(data)
        data=bytearray(original);data[-512+88]^=1;mutations.append(data)
        for at,value,fmt in ((200,0xffffffff,">I"),(204+8,1,">Q"),(204+24,len(original)+1,">Q"),(204,0x80000007,">I"),(72,0,">I")):
            mutations.append(edit_dmg(original,lambda table,at=at,value=value,fmt=fmt:struct.pack_into(fmt,table,at,value)))
        for index,data in enumerate(mutations):
            path=self.root/f"bad-dmg-{index}.dmg";path.write_bytes(data)
            result=run(NEW,"t","-tDmg",path,timeout=15);self.assertIn(result.returncode,(1,2),diagnostics(result))

    def test_adc_and_zlib_corruption(self):
        for name in ("adc.dmg","zlib.dmg"):
            original=(ROOT/name).read_bytes();data=bytearray(original);trailer=len(data)-512
            offset,length=struct.unpack_from(">QQ",data,trailer+24)
            data[offset]=0 if name=="adc.dmg" else data[offset]^1
            struct.pack_into(">I",data,trailer+88,zlib.crc32(data[offset:offset+length]))
            path=self.root/("corrupt-"+name);path.write_bytes(data)
            for cmd in ("t","x"):
                result=run(NEW,cmd,"-tDmg","-y",f"-o{self.root/name}",path,timeout=15)
                self.assertIn(result.returncode,(1,2),diagnostics(result))

    def test_nested_partition_and_selection(self):
        out=self.root/"part";self.unpack(NEW,ROOT/"zlib.dmg","Dmg",out)
        self.assertEqual(self.unpack(NEW,out/"0.hfs","HFS",self.root/"nested"),
                         {k:(v["size"],v["sha256"]) for k,v in CASES["plus.hfs"]["files"].items() if ":" not in k})
        selected=self.root/"selected"
        self.successful(NEW,"x","-y",f"-o{selected}",ROOT/"plus.hfs","MlibPlus/large.bin")
        self.assertEqual((selected/"MlibPlus/large.bin").stat().st_size,1400123)

    def test_detection_readonly_and_no_bad_dmg_fallback(self):
        for name in ("plus.hfs","hfsx.hfs","wrapped.hfs","copy.dmg","front.dmg","multi.dmg"):
            path=self.root/(name+".blob");path.write_bytes((ROOT/name).read_bytes());self.successful(NEW,"t",path)
        data=bytearray((ROOT/"copy.dmg").read_bytes());data[-512+88]^=1
        path=self.root/"bad-disk.blob";path.write_bytes(data)
        result=run(NEW,"t",path,timeout=15);self.assertIn(result.returncode,(1,2),diagnostics(result))
        for name,fmt in (("plus.hfs","HFS"),("zlib.dmg","Dmg")):
            path=self.root/name;path.write_bytes((ROOT/name).read_bytes());before=path.read_bytes()
            result=run(NEW,"a",f"-t{fmt}",path,self.source/"payload.bin")
            self.assertIn(result.returncode,(1,2),diagnostics(result));self.assertEqual(path.read_bytes(),before)


if __name__=="__main__":unittest.main(verbosity=2)
