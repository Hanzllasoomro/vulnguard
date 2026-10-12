import { useEffect } from 'react'
import Navbar from '../components/landing/Navbar.jsx'
import Hero from '../components/landing/Hero.jsx'
import StatBar from '../components/landing/StatBar.jsx'
import Features from '../components/landing/Features.jsx'
import HowItWorks from '../components/landing/HowItWorks.jsx'
import TechStack from '../components/landing/TechStack.jsx'
import CTABand from '../components/landing/CTABand.jsx'
import Footer from '../components/landing/Footer.jsx'

// Reveals elements with `.reveal-on-scroll` as they enter the viewport.
// Falls back to showing everything when IntersectionObserver is unavailable
// or the user prefers reduced motion.
function useScrollReveal() {
  useEffect(() => {
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    const nodes = Array.from(document.querySelectorAll('.reveal-on-scroll'))
    if (reduce || typeof IntersectionObserver === 'undefined') {
      nodes.forEach((n) => n.classList.add('is-visible'))
      return
    }
    const io = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add('is-visible')
            io.unobserve(entry.target)
          }
        })
      },
      { threshold: 0.12, rootMargin: '0px 0px -40px 0px' }
    )
    nodes.forEach((n) => io.observe(n))
    return () => io.disconnect()
  }, [])
}

export default function Landing() {
  useScrollReveal()

  useEffect(() => {
    document.title = 'VulnGuard — AI + rule-based vulnerability detection'
  }, [])

  return (
    <div className="landing">
      <Navbar />
      <main>
        <Hero />
        <StatBar />
        <Features />
        <HowItWorks />
        <TechStack />
        <CTABand />
      </main>
      <Footer />
    </div>
  )
}
