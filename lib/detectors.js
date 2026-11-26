/**
 * IOC Lookup — detectors.js
 * Pure regex-based IOC detection with lightweight false-positive filtering.
 * Loaded as a plain script (no module system) so it attaches to `window`.
 */
(function (global) {
  'use strict';

  // Full IANA root-zone TLD list (1,435 entries, data.iana.org 2026-11) — embedded as a
  // compact blob to keep the file readable. Validates the final label strictly, which both
  // improves recall on exotic ccTLDs/gTLDs (.zw, .pw, .su) and rejects non-TLD dotted strings
  // (event.code, host.ip, 8.13.4) whose last label is not a real TLD.
  const IANA_TLD_BLOB = 'aaa,aarp,abb,abbott,abbvie,abc,able,abogado,abudhabi,ac,academy,accenture,accountant,accountants,aco,actor,ad,ads,adult,ae,aeg,aero,aetna,af,afl,africa,ag,agakhan,agency,ai,aig,airbus,airforce,airtel,akdn,al,alibaba,alipay,allfinanz,allstate,ally,alsace,alstom,am,amazon,americanexpress,americanfamily,amex,amfam,amica,amsterdam,analytics,android,anquan,anz,ao,aol,apartments,app,apple,aq,aquarelle,ar,arab,aramco,archi,army,arpa,art,arte,as,asda,asia,associates,at,athleta,attorney,au,auction,audi,audible,audio,auspost,author,auto,autos,aw,aws,ax,axa,az,azure,ba,baby,baidu,banamex,band,bank,bar,barcelona,barclaycard,barclays,barefoot,bargains,baseball,basketball,bauhaus,bayern,bb,bbc,bbt,bbva,bcg,bcn,bd,be,beats,beauty,beer,berlin,best,bestbuy,bet,bf,bg,bh,bharti,bi,bible,bid,bike,bing,bingo,bio,biz,bj,black,blackfriday,blockbuster,blog,bloomberg,blue,bm,bms,bmw,bn,bnpparibas,bo,boats,boehringer,bofa,bom,bond,boo,book,booking,bosch,bostik,boston,bot,boutique,box,br,bradesco,bridgestone,broadway,broker,brother,brussels,bs,bt,build,builders,business,buy,buzz,bv,bw,by,bz,bzh,ca,cab,cafe,cal,call,calvinklein,cam,camera,camp,canon,capetown,capital,capitalone,car,caravan,cards,care,career,careers,cars,casa,case,cash,casino,cat,catering,catholic,cba,cbn,cbre,cc,cd,center,ceo,cern,cf,cfa,cfd,cg,ch,chanel,channel,charity,chase,chat,cheap,chintai,christmas,chrome,church,ci,cipriani,circle,cisco,citadel,citi,citic,city,ck,cl,claims,cleaning,click,clinic,clinique,clothing,cloud,club,clubmed,cm,cn,co,coach,codes,coffee,college,cologne,com,commbank,community,company,compare,computer,comsec,condos,construction,consulting,contact,contractors,cooking,cool,coop,corsica,country,coupon,coupons,courses,cpa,cr,credit,creditcard,creditunion,cricket,crown,crs,cruise,cruises,cu,cuisinella,cv,cw,cx,cy,cymru,cyou,cz,dad,dance,data,date,dating,datsun,day,dclk,dds,de,deal,dealer,deals,degree,delivery,dell,deloitte,delta,democrat,dental,dentist,desi,design,dev,dhl,diamonds,diet,digital,direct,directory,discount,discover,dish,diy,dj,dk,dm,dnp,do,docs,doctor,dog,domains,dot,download,drive,dtv,dubai,dupont,durban,dvag,dvr,dz,earth,eat,ec,eco,edeka,edu,education,ee,eg,email,emerck,energy,engineer,engineering,enterprises,epson,equipment,er,ericsson,erni,es,esq,estate,et,eu,eurovision,eus,events,exchange,expert,exposed,express,extraspace,fage,fail,fairwinds,faith,family,fan,fans,farm,farmers,fashion,fast,fedex,feedback,ferrari,ferrero,fi,fidelity,fido,film,final,finance,financial,fire,firestone,firmdale,fish,fishing,fit,fitness,fj,fk,flickr,flights,flir,florist,flowers,fly,fm,fo,foo,food,football,ford,forex,forsale,forum,foundation,fox,fr,free,fresenius,frl,frogans,frontier,ftr,fujitsu,fun,fund,furniture,futbol,fyi,ga,gal,gallery,gallo,gallup,game,games,gap,garden,gay,gb,gbiz,gd,gdn,ge,gea,gent,genting,george,gf,gg,ggee,gh,gi,gift,gifts,gives,giving,gl,glass,gle,global,globo,gm,gmail,gmbh,gmo,gmx,gn,godaddy,gold,goldpoint,golf,goodyear,goog,google,gop,got,gov,gp,gq,gr,grainger,graphics,gratis,green,gripe,grocery,group,gs,gt,gu,gucci,guge,guide,guitars,guru,gw,gy,hair,hamburg,hangout,haus,hbo,hdfc,hdfcbank,health,healthcare,help,here,hermes,hiphop,hisamitsu,hitachi,hiv,hk,hkt,hm,hn,hockey,holdings,holiday,homedepot,homegoods,homes,homesense,honda,horse,hospital,host,hosting,hot,hotels,hotmail,house,how,hr,hsbc,ht,hu,hughes,hyatt,hyundai,ibm,icbc,ice,icu,id,ie,ieee,ifm,ikano,il,im,imamat,imdb,immo,immobilien,in,inc,industries,infiniti,info,ing,ink,institute,insurance,insure,int,international,intuit,investments,io,ipiranga,iq,ir,irish,is,ismaili,ist,istanbul,it,itau,itv,jaguar,java,jcb,je,jeep,jetzt,jewelry,jio,jll,jm,jmp,jnj,jo,jobs,joburg,jot,joy,jp,jpmorgan,jprs,juegos,kaufen,kddi,ke,kerryhotels,kerryproperties,kfh,kg,kh,ki,kia,kids,kim,kindle,kitchen,kiwi,km,kn,koeln,komatsu,kosher,kp,kpmg,kpn,kr,krd,kred,kuokgroup,kw,ky,kyoto,kz,la,lacaixa,lamborghini,lamer,land,landrover,lanxess,lasalle,lat,latino,latrobe,law,lawyer,lb,lc,lds,lease,leclerc,lefrak,legal,lego,lexus,lgbt,li,lidl,life,lifeinsurance,lifestyle,lighting,like,lilly,limited,limo,lincoln,link,live,living,lk,llc,llp,loan,loans,locker,locus,lol,london,lotte,lotto,love,lpl,lplfinancial,lr,ls,lt,ltd,ltda,lu,lundbeck,luxe,luxury,lv,ly,ma,madrid,maif,maison,makeup,man,management,mango,map,market,marketing,markets,marriott,marshalls,mattel,mba,mc,mckinsey,md,me,med,media,meet,melbourne,meme,memorial,men,menu,merck,merckmsd,mg,mh,miami,microsoft,mil,mini,mint,mit,mitsubishi,mk,ml,mlb,mls,mm,mma,mn,mo,mobi,mobile,moda,moe,moi,mom,monash,money,monster,mormon,mortgage,moscow,moto,motorcycles,mov,movie,mp,mq,mr,ms,msd,mt,mtn,mtr,mu,museum,music,mv,mw,mx,my,mz,na,nab,nagoya,name,navy,nba,nc,ne,nec,net,netbank,netflix,network,neustar,new,news,next,nextdirect,nexus,nf,nfl,ng,ngo,nhk,ni,nico,nike,nikon,ninja,nissan,nissay,nl,no,nokia,norton,now,nowruz,nowtv,np,nr,nra,nrw,ntt,nu,nyc,nz,obi,observer,office,okinawa,olayan,olayangroup,ollo,om,omega,one,ong,onl,online,ooo,open,oracle,orange,org,organic,origins,osaka,otsuka,ott,ovh,pa,page,panasonic,paris,pars,partners,parts,party,pay,pccw,pe,pet,pf,pfizer,pg,ph,pharmacy,phd,philips,phone,photo,photography,photos,physio,pics,pictet,pictures,pid,pin,ping,pink,pioneer,pizza,pk,pl,place,play,playstation,plumbing,plus,pm,pn,pnc,pohl,poker,politie,porn,post,pr,praxi,press,prime,pro,prod,productions,prof,progressive,promo,properties,property,protection,pru,prudential,ps,pt,pub,pw,pwc,py,qa,qpon,quebec,quest,racing,radio,re,read,realestate,realtor,realty,recipes,red,redumbrella,rehab,reise,reisen,reit,reliance,ren,rent,rentals,repair,report,republican,rest,restaurant,review,reviews,rexroth,rich,richardli,ricoh,ril,rio,rip,ro,rocks,rodeo,rogers,room,rs,rsvp,ru,rugby,ruhr,run,rw,rwe,ryukyu,sa,saarland,safe,safety,sakura,sale,salon,samsclub,samsung,sandvik,sandvikcoromant,sanofi,sap,sarl,sas,save,saxo,sb,sbi,sbs,sc,scb,schaeffler,schmidt,scholarships,school,schule,schwarz,science,scot,sd,se,search,seat,secure,security,seek,select,sener,services,seven,sew,sex,sexy,sfr,sg,sh,shangrila,sharp,shell,shia,shiksha,shoes,shop,shopping,shouji,show,si,silk,sina,singles,site,sj,sk,ski,skin,sky,skype,sl,sling,sm,smart,smile,sn,sncf,so,soccer,social,softbank,software,sohu,solar,solutions,song,sony,soy,spa,space,sport,spot,sr,srl,ss,st,stada,staples,star,statebank,statefarm,stc,stcgroup,stockholm,storage,store,stream,studio,study,style,su,sucks,supplies,supply,support,surf,surgery,suzuki,sv,swatch,swiss,sx,sy,sydney,systems,sz,tab,taipei,talk,taobao,target,tatamotors,tatar,tattoo,tax,taxi,tc,tci,td,tdk,team,tech,technology,tel,temasek,tennis,teva,tf,tg,th,thd,theater,theatre,tiaa,tickets,tienda,tips,tires,tirol,tj,tjmaxx,tjx,tk,tkmaxx,tl,tm,tmall,tn,to,today,tokyo,tools,top,toray,toshiba,total,tours,town,toyota,toys,tr,trade,trading,training,travel,travelers,travelersinsurance,trust,trv,tt,tube,tui,tunes,tushu,tv,tvs,tw,tz,ua,ubank,ubs,ug,uk,unicom,university,uno,uol,ups,us,uy,uz,va,vacations,vana,vanguard,vc,ve,vegas,ventures,verisign,versicherung,vet,vg,vi,viajes,video,vig,viking,villas,vin,vip,virgin,visa,vision,viva,vivo,vlaanderen,vn,vodka,volvo,vote,voting,voto,voyage,vu,wales,walmart,walter,wang,wanggou,watch,watches,weather,weatherchannel,web,webcam,weber,website,wed,wedding,weibo,weir,wf,whoswho,wien,wiki,williamhill,win,windows,wine,winners,wme,woodside,work,works,world,wow,ws,wtc,wtf,xbox,xerox,xin,xn--11b4c3d,xn--1ck2e1b,xn--1qqw23a,xn--2scrj9c,xn--30rr7y,xn--3bst00m,xn--3ds443g,xn--3e0b707e,xn--3hcrj9c,xn--3pxu8k,xn--42c2d9a,xn--45br5cyl,xn--45brj9c,xn--45q11c,xn--4dbrk0ce,xn--4gbrim,xn--54b7fta0cc,xn--55qw42g,xn--55qx5d,xn--5su34j936bgsg,xn--5tzm5g,xn--6frz82g,xn--6qq986b3xl,xn--80adxhks,xn--80ao21a,xn--80aqecdr1a,xn--80asehdb,xn--80aswg,xn--8y0a063a,xn--90a3ac,xn--90ae,xn--90ais,xn--9dbq2a,xn--9et52u,xn--9krt00a,xn--b4w605ferd,xn--bck1b9a5dre4c,xn--c1avg,xn--c2br7g,xn--cck2b3b,xn--cckwcxetd,xn--cg4bki,xn--clchc0ea0b2g2a9gcd,xn--czr694b,xn--czrs0t,xn--czru2d,xn--d1acj3b,xn--d1alf,xn--e1a4c,xn--eckvdtc9d,xn--efvy88h,xn--fct429k,xn--fhbei,xn--fiq228c5hs,xn--fiq64b,xn--fiqs8s,xn--fiqz9s,xn--fjq720a,xn--flw351e,xn--fpcrj9c3d,xn--fzc2c9e2c,xn--fzys8d69uvgm,xn--g2xx48c,xn--gckr3f0f,xn--gecrj9c,xn--gk3at1e,xn--h2breg3eve,xn--h2brj9c,xn--h2brj9c8c,xn--hxt814e,xn--i1b6b1a6a2e,xn--imr513n,xn--io0a7i,xn--j1aef,xn--j1amh,xn--j6w193g,xn--jlq480n2rg,xn--jvr189m,xn--kcrx77d1x4a,xn--kprw13d,xn--kpry57d,xn--kput3i,xn--l1acc,xn--lgbbat1ad8j,xn--mgb9awbf,xn--mgba3a3ejt,xn--mgba3a4f16a,xn--mgba7c0bbn0a,xn--mgbaam7a8h,xn--mgbab2bd,xn--mgbah1a3hjkrd,xn--mgbai9azgqp6j,xn--mgbayh7gpa,xn--mgbbh1a,xn--mgbbh1a71e,xn--mgbc0a9azcg,xn--mgbca7dzdo,xn--mgbcpq6gpa1a,xn--mgberp4a5d4ar,xn--mgbgu82a,xn--mgbi4ecexp,xn--mgbpl2fh,xn--mgbt3dhd,xn--mgbtx2b,xn--mgbx4cd0ab,xn--mix891f,xn--mk1bu44c,xn--mxtq1m,xn--ngbc5azd,xn--ngbe9e0a,xn--ngbrx,xn--node,xn--nqv7f,xn--nqv7fs00ema,xn--nyqy26a,xn--o3cw4h,xn--ogbpf8fl,xn--otu796d,xn--p1acf,xn--p1ai,xn--pgbs0dh,xn--pssy2u,xn--q7ce6a,xn--q9jyb4c,xn--qcka1pmc,xn--qxa6a,xn--qxam,xn--rhqv96g,xn--rovu88b,xn--rvc1e0am3e,xn--s9brj9c,xn--ses554g,xn--t60b56a,xn--tckwe,xn--tiq49xqyj,xn--unup4y,xn--vermgensberater-ctb,xn--vermgensberatung-pwb,xn--vhquv,xn--vuq861b,xn--w4r85el8fhu5dnra,xn--w4rs40l,xn--wgbh1c,xn--wgbl6a,xn--xhq521b,xn--xkc2al3hye2a,xn--xkc2dl3a5ee0h,xn--y9a3aq,xn--yfro4i67o,xn--ygbi2ammx,xn--zfr164b,xxx,xyz,yachts,yahoo,yamaxun,yandex,ye,yodobashi,yoga,yokohama,you,youtube,yt,yun,za,zappos,zara,zero,zip,zm,zone,zuerich,zw';
  const COMMON_TLDS = new Set(IANA_TLD_BLOB.split(','));
  // Common multi-part public suffixes (second-level ccTLD namespaces) — informational;
  // single-label validation already covers them since the final ccTLD is in the IANA list.
  const MULTIPART_SUFFIXES = new Set([
    'co.za', 'ac.za', 'gov.za', 'org.za', 'co.zw', 'ac.zw', 'org.zw', 'gov.zw',
    'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'com.au', 'edu.au', 'co.nz', 'co.ke',
    'or.jp', 'co.jp', 'com.br', 'co.in', 'com.ng', 'gov.ng'
  ]);

  const RE = {
    // IPv4 — each octet 0-255
    ipv4: /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g,

    // IPv6 — covers full and compressed (::) forms, good enough for page scanning
    ipv6: /\b(?:[A-Fa-f0-9]{1,4}:){2,7}(?::[A-Fa-f0-9]{1,4}){1,7}\b|\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b/g,

    // URLs (http/https only — avoids ftp/file noise)
    url: /\bhttps?:\/\/[^\s<>"'`\]\)]+/gi,

    // Bare domains — letters/digits/hyphen labels + a plausible TLD
    domain: /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b/gi,

    // Hashes
    md5: /\b[a-fA-F0-9]{32}\b/g,
    sha1: /\b[a-fA-F0-9]{40}\b/g,
    sha256: /\b[a-fA-F0-9]{64}\b/g,

    // CVE identifiers
    cve: /\bCVE-\d{4}-\d{4,7}\b/gi,

    // Emails
    email: /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}\b/g,

    // Windows Event IDs — context-anchored only: the keyword (event id / event_id /
    // eventid / EventID / eid / event.code) must directly precede the digits, or bare
    // numbers would false-positive on everything. The digits live in capture group 1.
    eventid: /\b(?:event[\s._]?(?:id|code)|eventid|eid)\s*[:=#>]?\s*(\d{1,5})\b/gi
  };

  function isPlausibleDomain(match) {
    const parts = match.toLowerCase().split('.');
    const tld = parts[parts.length - 1];
    const tld2 = parts.length > 2 ? parts.slice(-2).join('.') : null;
    if (!COMMON_TLDS.has(tld) && !(tld2 && MULTIPART_SUFFIXES.has(tld2))) return false;
    // Reject things that are purely numeric (already handled by ipv4, but guard anyway)
    if (parts.every((p) => /^\d+$/.test(p))) return false;
    // Reject single-letter-looking abbreviations like "e.g" / "i.e"
    if (match.length < 5) return false;
    return true;
  }

  function dedupeOverlaps(matches) {
    // Sort by start index, then by longest match first so URLs/hashes win over
    // a shorter domain/number substring they contain.
    matches.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));
    const result = [];
    let lastEnd = -1;
    for (const m of matches) {
      if (m.start >= lastEnd) {
        result.push(m);
        lastEnd = m.end;
      }
    }
    return result;
  }

  /**
   * Scan a block of plain text and return an array of
   * { type, value, start, end } IOC matches, longest/priority match wins
   * on overlap (e.g. a URL swallows the domain inside it).
   */
  const BUILTIN_TYPES = ['ip', 'domain', 'url', 'hash', 'cve', 'email', 'eventid'];
  const CUSTOM_PATTERN_TYPES = [...BUILTIN_TYPES, 'custom', 'cmdb'];

  /**
   * Compile raw user settings into a scan config.
   * settings.detectors:      { ip: true, domain: false, ... } — missing keys default to enabled
   * settings.customPatterns: [ { name, type, pattern } ] — type is a builtin type or "custom"
   * settings.exceptions:     [ regex strings ] — matches whose value hits one are dropped entirely
   * Returns { config, errors } — invalid regexes are skipped and reported, never fatal.
   */
  function buildScanConfig(settings) {
    const errors = [];
    const enabledTypes = {};
    for (const t of BUILTIN_TYPES) {
      enabledTypes[t] = !settings || !settings.detectors || settings.detectors[t] !== false;
    }
    const customPatterns = [];
    for (const row of (settings && settings.customPatterns) || []) {
      if (!row || !row.pattern) continue;
      try {
        customPatterns.push({
          name: row.name || 'custom',
          type: CUSTOM_PATTERN_TYPES.includes(row.type) ? row.type : 'custom',
          regex: new RegExp(row.pattern, 'gi')
        });
      } catch (err) {
        errors.push(`Custom pattern "${row.name || row.pattern}" is not a valid regex: ${err.message}`);
      }
    }
    const exceptions = [];
    for (const line of (settings && settings.exceptions) || []) {
      if (!line || !line.trim()) continue;
      try {
        exceptions.push(new RegExp(line.trim(), 'i'));
      } catch (err) {
        errors.push(`Exception "${line}" is not a valid regex: ${err.message}`);
      }
    }
    return { config: { enabledTypes, customPatterns, exceptions }, errors };
  }

  function isExcepted(value, exceptions) {
    return (exceptions || []).some((re) => re.test(value));
  }

  function scanText(text, config) {
    if (!text || text.length < 4) return [];
    const found = [];

    const pushAll = (re, type, filter, group) => {
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(text)) !== null) {
        let value = m[0];
        let start = m.index;
        let end = m.index + value.length;
        if (group && m[group]) {
          // capture-group extraction: value/offsets track the group, not the context anchor
          value = m[group];
          start = m.index + m[0].lastIndexOf(value);
          end = start + value.length;
        }
        // Trim trailing sentence punctuation a greedy match can swallow (e.g. "...payload.exe.")
        if (type === 'url') {
          const trimmed = value.replace(/[.,;:!?]+$/, '');
          end -= value.length - trimmed.length;
          value = trimmed;
        }
        if (!filter || filter(value)) {
          found.push({ type, value, start, end });
        }
        if (m[0].length === 0) re.lastIndex++; // guard against zero-width loops
      }
    };

    // User-defined patterns run first so they win overlaps against builtin noise.
    for (const pat of (config && config.customPatterns) || []) {
      pushAll(pat.regex, pat.type);
    }

    const enabled = (t) => !config || !config.enabledTypes || config.enabledTypes[t] !== false;

    // Priority order matters for overlap resolution: more specific first.
    if (enabled('url')) pushAll(RE.url, 'url');
    if (enabled('hash')) {
      pushAll(RE.sha256, 'hash');
      pushAll(RE.sha1, 'hash');
    }
    if (enabled('cve')) pushAll(RE.cve, 'cve');
    if (enabled('email')) pushAll(RE.email, 'email');
    if (enabled('ip')) {
      pushAll(RE.ipv6, 'ip');
      pushAll(RE.ipv4, 'ip');
    }
    if (enabled('hash')) pushAll(RE.md5, 'hash');
    if (enabled('eventid')) {
      pushAll(RE.eventid, 'eventid', (v) => {
        const n = parseInt(v, 10);
        return n >= 1 && n <= 65535;
      }, 1);
    }
    if (enabled('domain')) pushAll(RE.domain, 'domain', isPlausibleDomain);

    const exceptions = config && config.exceptions;
    const filtered = exceptions && exceptions.length
      ? found.filter((m) => !isExcepted(m.value, exceptions))
      : found;

    return dedupeOverlaps(filtered);
  }

  global.IOCDetectors = { scanText, buildScanConfig, isPlausibleDomain, RE, BUILTIN_TYPES };
})(typeof window !== 'undefined' ? window : globalThis);
