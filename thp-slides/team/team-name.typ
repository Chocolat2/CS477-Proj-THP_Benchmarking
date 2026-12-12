// Renders the team name's Japanese part as a vector PDF for main.tex
// (pdflatex here has no CJK fonts). Rebuild the three colours with:
//   typst compile --input color=FFFFFF team/team-name.typ team/team-name-white.pdf
//   typst compile --input color=5B6B76 --input weight=regular team/team-name.typ team/team-name-muted.pdf
//   typst compile --input color=8FB8C4 --input weight=regular team/team-name.typ team/team-name-mist.pdf
#set page(width: auto, height: auto, margin: 0pt, fill: none)
#set text(font: "Hiragino Sans", weight: sys.inputs.at("weight", default: "bold"), size: 20pt, fill: rgb(sys.inputs.at("color", default: "FFFFFF")), top-edge: "ascender", bottom-edge: "descender")
いち苺
